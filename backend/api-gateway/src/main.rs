// Pre-production scaffolding: some items are intentionally unused while
// features are wired up. This crate-level allow keeps `clippy -D warnings`
// green without deleting code we are about to use. Remove before GA.
#![allow(dead_code)]
#![recursion_limit = "512"]

use anyhow::{Context, Result};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, StatusCode},
    middleware::Next,
    response::Response,
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::SystemTime};
use tokio::{net::TcpListener, sync::RwLock};
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing::{debug, info, warn};
use uuid::Uuid;

mod config;
mod handlers;
mod middleware;
use middleware::metrics::MetricsCollector;
mod models;
mod routes;
mod services;
mod utils;

pub use models::response::ApiResponse;

use config::AppConfig;
use services::{
    blockchain::BlockchainService, database::DatabaseService, proxy_service::ProxyService,
    redis::RedisService,
};

// Application state shared across handlers
#[derive(Clone)]
pub struct AppState {
    pub db: Arc<DatabaseService>,
    pub redis: Arc<RedisService>,
    pub blockchain: Arc<BlockchainService>,
    pub config: Arc<AppConfig>,
    pub active_sessions: Arc<RwLock<HashMap<String, SessionInfo>>>,
    pub metrics: Arc<MetricsCollector>,
    /// HTTP proxy to downstream microservices (auth/users → user-service,
    /// submissions → submission-service, etc.) with circuit breaking + retries.
    pub proxy: Arc<ProxyService>,
    /// Prometheus-text-format registry. Kept alongside the existing per-endpoint
    /// `MetricsCollector` so the gateway emits the same `verdyx_*` schema as
    /// every other service for the root `/metrics` scrape.
    pub prom_metrics: shared::MetricsRegistry,
    /// Shared so `/api` and `/api/v1` can't be used to double the limit.
    pub auth_rate_limit: Arc<middleware::rate_limiter::AuthRateLimit>,
    /// Per-person limits on starting scans and on live site checks.
    pub scan_rate_limit: Arc<middleware::rate_limiter::UsageLimit>,
    pub site_check_rate_limit: Arc<middleware::rate_limiter::UsageLimit>,
}

// Session information for active users
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub user_id: Uuid,
    pub wallet_address: Option<String>,
    pub reputation_score: i32,
    pub last_activity: u64,
    pub permissions: Vec<String>,
}

// ApiResponse moved to models::response

// Middleware for authentication
async fn auth_middleware(
    State(state): State<AppState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Result<Response, StatusCode> {
    // Extract authorization header
    let auth_header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok());

    if let Some(auth_header) = auth_header {
        if let Some(token) = auth_header.strip_prefix("Bearer ") {
            // Check if token is blacklisted
            let blacklist_key = format!("jwt_blacklist:{token}");
            {
                let mut conn = state.redis.connection_pool.clone();
                let is_blacklisted: Option<String> = redis::cmd("GET")
                    .arg(&blacklist_key)
                    .query_async(&mut conn)
                    .await
                    .ok()
                    .flatten();

                if is_blacklisted.is_some() {
                    warn!("Attempted use of blacklisted token");
                    return Err(StatusCode::UNAUTHORIZED);
                }
            }

            // Validate JWT token
            match utils::crypto::validate_jwt(token, &state.config.security.jwt_secret) {
                Ok(claims) => {
                    // Check if session is still active
                    let sessions = state.active_sessions.read().await;
                    if let Some(session_info) = sessions.get(&claims.sub) {
                        // Add user info to request extensions
                        request.extensions_mut().insert(claims);
                        request.extensions_mut().insert(session_info.clone());
                        return Ok(next.run(request).await);
                    }
                }
                Err(e) => {
                    warn!("JWT validation failed: {}", e);
                }
            }
        }
    }

    // For public endpoints, continue without authentication
    let path = request.uri().path();
    if path.starts_with("/api/v1/health")
        || path.starts_with("/api/v1/auth/login")
        || path.starts_with("/api/v1/auth/register")
        || path.starts_with("/api/v1/auth/refresh")
        || path.starts_with("/api/v1/auth/forgot-password")
        || path.starts_with("/api/v1/auth/reset-password")
    {
        return Ok(next.run(request).await);
    }

    Err(StatusCode::UNAUTHORIZED)
}

// Middleware for request logging
async fn logging_middleware(request: axum::extract::Request, next: Next) -> Response {
    let start_time = SystemTime::now();
    let method = request.method().clone();
    let uri = request.uri().clone();

    debug!("Incoming request: {} {}", method, uri);

    let response = next.run(request).await;

    let elapsed = start_time.elapsed().unwrap_or_default();
    info!(
        "Request completed: {} {} - Status: {} - Duration: {:?}",
        method,
        uri,
        response.status(),
        elapsed
    );
    response
}

// Initialize services
async fn initialize_services(
    config: &AppConfig,
) -> Result<(DatabaseService, RedisService, BlockchainService)> {
    info!("Initializing services...");

    // Initialize database with connection pool
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(config.database.max_connections)
        .connect(&config.database.url)
        .await
        .context("Failed to connect to database")?;

    let db = DatabaseService::new(pool);

    // Run database migrations
    sqlx::migrate!("./migrations")
        .run(db.pool())
        .await
        .context("Failed to run database migrations")?;

    // Initialize Redis
    let redis = RedisService::new(&config.redis.url)
        .await
        .context("Failed to initialize Redis service")?;

    // Read-only chain access for the health check; no signing key.
    let blockchain = BlockchainService::new(&config.blockchain)
        .context("Failed to initialize blockchain service")?;

    info!("All services initialized successfully");
    Ok((db, redis, blockchain))
}

// Load configuration from environment or config files
fn load_config() -> Result<AppConfig> {
    AppConfig::load().context("Failed to load configuration")
}

// // Utility function to get current timestamp
// fn current_timestamp() -> u64 {
//     SystemTime::now()
//         .duration_since(UNIX_EPOCH)
//         .unwrap_or_default()
//         .as_secs()
// }

// Graceful shutdown handler — waits for SIGINT (Ctrl+C) or SIGTERM (sent by
// Docker/Kubernetes on stop/rollout) so in-flight requests can drain.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => warn!("failed to install SIGTERM handler: {e}"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }

    info!("Shutdown signal received, starting graceful shutdown...");
}

#[tokio::main]
async fn main() -> Result<()> {
    handlers::health::mark_started();
    dotenvy::dotenv().ok();

    // Initialize tracing for logging
    let _error_reporting =
        shared::observability::error_reporting::init("api-gateway", env!("CARGO_PKG_VERSION"));
    {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_target(false)
            .compact()
            .finish()
            .with(shared::observability::error_reporting::layer())
            .init();
    }

    info!("Starting Verdyx API Gateway v{}", env!("CARGO_PKG_VERSION"));

    // Load configuration
    let config = load_config()?;
    info!(config.server.host, config.server.port);

    // Initialize metrics collector
    let metrics_collector = Arc::new(MetricsCollector::new());

    // Initialize services
    let (db, redis, blockchain) = initialize_services(&config).await?;

    // Initialize the downstream-service proxy (auth/users → user-service, etc.)
    let proxy = Arc::new(
        ProxyService::new(services::proxy_service::ProxyConfig::default())
            .context("Failed to initialize proxy service")?,
    );

    use middleware::rate_limiter::{AuthRateLimit, ClientIp, UsageLimit};
    let client_ip = ClientIp::from_env();
    let auth_rate_limit = Arc::new(AuthRateLimit::from_env(client_ip.clone()));
    let scan_rate_limit = Arc::new(UsageLimit::scans_from_env(client_ip.clone()));
    let site_check_rate_limit = Arc::new(UsageLimit::site_checks_from_env(client_ip.clone()));
    let audit_client_ip = client_ip;
    {
        let (auth, scans, site_checks) = (
            auth_rate_limit.clone(),
            scan_rate_limit.clone(),
            site_check_rate_limit.clone(),
        );
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            loop {
                interval.tick().await;
                auth.cleanup().await;
                scans.cleanup().await;
                site_checks.cleanup().await;
            }
        });
    }

    // Create application state
    let state = AppState {
        auth_rate_limit,
        scan_rate_limit,
        site_check_rate_limit,
        db: Arc::new(db),
        redis: Arc::new(redis),
        blockchain: Arc::new(blockchain),
        config: Arc::new(config.clone()),
        active_sessions: Arc::new(RwLock::new(HashMap::new())),
        metrics: metrics_collector.clone(),
        proxy,
        prom_metrics: shared::MetricsRegistry::new("api-gateway", env!("CARGO_PKG_VERSION")),
    };

    // Create CORS layer from config
    let allowed_origins: Vec<_> = state
        .config
        .security
        .cors
        .allowed_origins
        .iter()
        .filter_map(|origin| origin.parse::<axum::http::HeaderValue>().ok())
        .collect();

    let cors = CorsLayer::new()
        .allow_origin(allowed_origins)
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
            axum::http::Method::PATCH,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            "X-API-Key".parse().unwrap(),
            middleware::auth::WEB_CLIENT_HEADER.parse().unwrap(),
        ])
        .allow_credentials(true);

    // Tower middleware that increments the `verdyx_http_requests_total` /
    // `verdyx_http_errors_total` counters exposed by `/metrics`. Kept as a
    // tiny closure so we can hand each request a cheap clone of the registry.
    let prom_registry = state.prom_metrics.clone();
    services::audit::spawn_retention(state.db.pool().clone());
    services::retention::spawn(state.clone());
    services::chain_indexer::spawn(state.clone());
    services::webhook_delivery::spawn(state.clone());
    services::storage_scan::spawn(state.clone());
    services::status::spawn(state.clone());
    handlers::assets::spawn(state.clone());
    services::monitoring::spawn(state.clone());
    services::alert_email::spawn(state.clone());
    services::github_issues::spawn(state.clone());
    services::mailbox::spawn(state.clone());
    let app = routes::create_router(state)
        .layer(axum::middleware::from_fn(move |req, next| {
            let ip = audit_client_ip.clone();
            async move { services::audit::with_request_meta(ip, req, next).await }
        }))
        .layer(axum::middleware::from_fn(move |req, next| {
            let r = prom_registry.clone();
            async move { shared::metrics_mw::track_with(r, req, next).await }
        }))
        .layer(TraceLayer::new_for_http())
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
        .layer(cors)
        .layer(DefaultBodyLimit::max(100 * 1024 * 1024)); // matches the upload form limit

    // Create server address
    let addr = SocketAddr::from(([0, 0, 0, 0], config.server.port));

    // Create TCP listener
    let listener = TcpListener::bind(addr)
        .await
        .context("Failed to bind to address")?;

    info!("🚀 Verdyx API Gateway running on http://{}", addr);
    info!(
        "📚 API Documentation available at http://{}/api/v1/docs",
        addr
    );
    info!("🔍 Health check available at http://{}/api/v1/health", addr);

    // Start server with graceful shutdown
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("Server error")?;

    info!("Verdyx API Gateway shut down gracefully");
    Ok(())
}
