//! The live feed (`/ws`): tells a connection when a scan it may see changes.
//!
//! - Signed in (session cookie, Bearer or API key): the scans you, or a team
//!   you're in, own, and scans posted for a bounty.
//! - With `?submissionId=<id>`: only that scan, if you could open it. This is
//!   all a signed-out visitor can use.
//!
//! Access to the scan is checked for every event, and who is connected every
//! [`RECHECK`], so losing access takes effect on an open connection.

use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::time::Duration;
use tracing::{debug, warn};
use uuid::Uuid;

use super::submission::{load_visible_submission, may_be_told_of};
use crate::middleware::auth::{identify, Claims, WEB_CLIENT_HEADER};
use crate::AppState;

/// How often an open connection is pinged and its session or key checked again.
const RECHECK: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 25 });

const COMPLETED: &str = "events:analysis_completed";
const UPDATED: &str = "events:analysis_updated";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedQuery {
    submission_id: Option<Uuid>,
}

pub async fn ws_proxy(
    State(state): State<AppState>,
    Query(query): Query<FeedQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(headers) = trusted_headers(headers, &state.config.security.cors.allowed_origins)
    else {
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    };
    let claims = match who_is_it(&state, &headers).await {
        Ok(claims) => claims,
        Err(response) => return *response,
    };
    if claims.is_none() && query.submission_id.is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            "sign in, or name a scan with ?submissionId=",
        )
            .into_response();
    }
    let viewer = Viewer {
        state,
        headers,
        claims,
        named: query.submission_id,
    };
    ws.on_upgrade(move |socket| handle_ws_client(socket, viewer))
}

/// The headers to identify the caller by; `None` refuses the connection.
///
/// A browser can't add [`WEB_CLIENT_HEADER`] to a WebSocket, and CORS doesn't
/// cover one, so any site could open this with a visitor's session cookie. A
/// browser does always send `Origin`, and pages can't change it: one of our
/// own origins stands in for the header, and any other is refused. Without an
/// `Origin` the cookie doesn't count. A request with a key or Bearer token
/// can't come from a web page, so its `Origin` doesn't matter.
fn trusted_headers(mut headers: HeaderMap, allowed: &[String]) -> Option<HeaderMap> {
    if headers.contains_key("x-api-key") || headers.contains_key(header::AUTHORIZATION) {
        return Some(headers);
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        if !allowed.iter().any(|a| a.as_bytes() == origin.as_bytes()) {
            return None;
        }
        headers.insert(WEB_CLIENT_HEADER, HeaderValue::from_static("web"));
    }
    Some(headers)
}

/// Identifies the caller the way the REST API does.
async fn who_is_it(state: &AppState, headers: &HeaderMap) -> Result<Option<Claims>, Box<Response>> {
    let mut request = Request::new(Body::empty());
    *request.uri_mut() = axum::http::Uri::from_static("/ws");
    *request.headers_mut() = headers.clone();
    identify(state, &mut request).await?;
    Ok(request.extensions_mut().remove::<Claims>())
}

/// Who is on a connection, and what they asked for.
struct Viewer {
    state: AppState,
    headers: HeaderMap,
    claims: Option<Claims>,
    named: Option<Uuid>,
}

impl Viewer {
    /// Checks the session or key again. False if it no longer works.
    async fn still_signed_in(&mut self) -> bool {
        if self.claims.is_none() {
            return true; // signed out; each event is checked on its own
        }
        self.claims = who_is_it(&self.state, &self.headers).await.ok().flatten();
        self.claims.is_some()
    }

    /// Whether to send an event about this scan. A check that fails is a no.
    async fn may_receive(&self, scan: Uuid) -> bool {
        let claims = self.claims.as_ref();
        match self.named {
            Some(named) => {
                named == scan
                    && load_visible_submission(&self.state, scan, claims)
                        .await
                        .is_ok()
            }
            None => may_be_told_of(&self.state, scan, claims)
                .await
                .unwrap_or(false),
        }
    }
}

/// The message for a Redis event, and the scan it is about. `None` if it
/// doesn't name one, since then nobody can be shown to have access.
fn envelope(channel: &str, payload: &str) -> Option<(Uuid, String)> {
    let event: serde_json::Value = serde_json::from_str(payload).ok()?;
    let scan: Uuid = event.get("submission_id")?.as_str()?.parse().ok()?;
    let kind = if channel == COMPLETED {
        "analysis_completed"
    } else {
        "analysis_updated"
    };
    let message = serde_json::json!({
        "type": kind,
        "data": {
            "submissionId": scan,
            "status": event.get("status"),
            "isMalicious": event.get("is_malicious"),
            "confidenceScore": event.get("confidence_score"),
        }
    });
    Some((scan, message.to_string()))
}

async fn subscribe(redis_url: &str) -> redis::RedisResult<redis::aio::PubSub> {
    let client = redis::Client::open(redis_url)?;
    let mut pubsub = client.get_async_connection().await?.into_pubsub();
    // One at a time: this client loses its place if one command subscribes to
    // two channels, and the stream ends.
    pubsub.subscribe(UPDATED).await?;
    pubsub.subscribe(COMPLETED).await?;
    Ok(pubsub)
}

async fn handle_ws_client(socket: WebSocket, mut viewer: Viewer) {
    let (mut client_tx, mut client_rx) = socket.split();

    let feed = async move {
        // Closing tells the client to try again later.
        let mut pubsub = match subscribe(&viewer.state.config.redis.url).await {
            Ok(pubsub) => pubsub,
            Err(e) => {
                warn!("Live feed can't subscribe to Redis: {e}");
                return;
            }
        };
        let welcome = serde_json::json!({
            "type": "connected",
            "status": "live",
            "timestamp": chrono::Utc::now().to_rfc3339(),
        });
        if client_tx
            .send(Message::Text(welcome.to_string().into()))
            .await
            .is_err()
        {
            return;
        }

        let mut events = pubsub.on_message();
        let mut recheck = tokio::time::interval(RECHECK);
        loop {
            let message = tokio::select! {
                // First, so a busy feed can't put the check off.
                biased;
                _ = recheck.tick() => {
                    if !viewer.still_signed_in().await {
                        break;
                    }
                    Message::Ping(axum::body::Bytes::new())
                }
                event = events.next() => {
                    let Some(event) = event else { break };
                    let payload: String = event.get_payload().unwrap_or_default();
                    let Some((scan, text)) = envelope(event.get_channel_name(), &payload) else {
                        continue;
                    };
                    if !viewer.may_receive(scan).await {
                        continue;
                    }
                    Message::Text(text.into())
                }
            };
            if client_tx.send(message).await.is_err() {
                break;
            }
        }
        let _ = client_tx.close().await;
    };

    let client_gone = async move {
        while let Some(Ok(msg)) = client_rx.next().await {
            if matches!(msg, Message::Close(_)) {
                break;
            }
        }
    };

    tokio::select! {
        _ = feed => {},
        _ = client_gone => {},
    }

    debug!("WebSocket client disconnected");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::{
        api_key,
        auth::JwtService,
        rate_limiter::{AuthRateLimit, ClientIp, UsageLimit},
    };
    use std::sync::Arc;
    use tokio_tungstenite::tungstenite::{
        client::IntoClientRequest, Error as WsError, Message as WsMessage,
    };

    const SITE: &str = "https://site.example";

    type Socket = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// The real router on a local port, with a real database and Redis.
    struct Gateway {
        state: AppState,
        addr: std::net::SocketAddr,
    }

    impl Gateway {
        /// Needs `REDIS_URL` and `API_GATEWAY_DATABASE_URL` (or
        /// `DATABASE_URL`), which CI sets; `None` without them.
        async fn start() -> Option<Self> {
            let db_url = std::env::var("API_GATEWAY_DATABASE_URL")
                .or_else(|_| std::env::var("DATABASE_URL"))
                .ok()?;
            let redis_url = std::env::var("REDIS_URL").ok()?;
            let pool = sqlx::PgPool::connect(&db_url).await.unwrap();
            sqlx::migrate!("./migrations").run(&pool).await.unwrap();

            let mut config = crate::config::AppConfig::default();
            config.redis.url = redis_url.clone();
            config.security.jwt_secret = "live-feed-test-key-of-at-least-32-chars".into();
            config.security.cors.allowed_origins = vec![SITE.into()];
            let ip = ClientIp::new(None, false);
            let state = AppState {
                db: Arc::new(crate::services::database::DatabaseService::new(pool)),
                redis: Arc::new(
                    crate::services::redis::RedisService::new(&redis_url)
                        .await
                        .unwrap(),
                ),
                blockchain: Arc::new(
                    crate::services::blockchain::BlockchainService::new(&config.blockchain)
                        .unwrap(),
                ),
                config: Arc::new(config),
                active_sessions: Default::default(),
                metrics: Arc::new(crate::middleware::metrics::MetricsCollector::new()),
                proxy: Arc::new(
                    crate::services::proxy_service::ProxyService::new(Default::default()).unwrap(),
                ),
                prom_metrics: shared::MetricsRegistry::new("api-gateway", "test"),
                auth_rate_limit: Arc::new(AuthRateLimit::new(100, ip.clone())),
                scan_rate_limit: Arc::new(UsageLimit::new("scans", 100, 100, ip.clone())),
                site_check_rate_limit: Arc::new(UsageLimit::new("checks", 100, 100, ip)),
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let app = crate::routes::create_router(state.clone());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Some(Self { state, addr })
        }

        fn cookie(&self, user: Uuid, role: &str) -> String {
            let claims = Claims::new(user, "a@example.test".into(), role.into(), 1);
            let jwt = JwtService::new(&self.state.config.security.jwt_secret)
                .generate_token(&claims)
                .unwrap();
            format!("verdyx_access={jwt}")
        }

        /// Connects and waits for the welcome, after which no event is missed.
        /// `Err` is the HTTP status of a refused connection.
        async fn connect(
            &self,
            path: &str,
            headers: &[(&'static str, &str)],
        ) -> Result<Socket, u16> {
            let mut request = format!("ws://{}{path}", self.addr)
                .into_client_request()
                .unwrap();
            for (name, value) in headers {
                request.headers_mut().insert(*name, value.parse().unwrap());
            }
            match tokio_tungstenite::connect_async(request).await {
                Ok((mut socket, _)) => {
                    assert_eq!(next(&mut socket).await["type"], "connected");
                    Ok(socket)
                }
                Err(WsError::Http(response)) => Err(response.status().as_u16()),
                Err(e) => panic!("{e}"),
            }
        }

        /// A signed-in browser tab on the site.
        async fn tab(&self, user: Uuid) -> Socket {
            let cookie = self.cookie(user, "user");
            self.connect("/ws", &[("origin", SITE), ("cookie", &cookie)])
                .await
                .unwrap()
        }

        async fn scan(&self, owner: Uuid, team: Option<Uuid>, by_link: bool) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO submissions (id, submitter_id, url, submission_type, analysis_status,
                                          metadata, organization_id, shared_by_link)
                 VALUES ($1, $2, 'https://example.test', 'url', 'completed', '{}'::jsonb, $3, $4)",
            )
            .bind(id)
            .bind(owner)
            .bind(team)
            .bind(by_link)
            .execute(self.state.db.pool())
            .await
            .unwrap();
            id
        }

        async fn team(&self, members: &[Uuid]) -> Uuid {
            let team = Uuid::new_v4();
            sqlx::query("INSERT INTO organizations (id, name, created_by) VALUES ($1, 'Feed', $2)")
                .bind(team)
                .bind(members[0])
                .execute(self.state.db.pool())
                .await
                .unwrap();
            for member in members {
                sqlx::query(
                    "INSERT INTO organization_members (organization_id, user_id, role)
                     VALUES ($1, $2, 'admin')",
                )
                .bind(team)
                .bind(member)
                .execute(self.state.db.pool())
                .await
                .unwrap();
            }
            team
        }

        /// What the analysis worker publishes when a scan finishes.
        async fn finish(&self, scan: Uuid) {
            let event = serde_json::json!({
                "submission_id": scan, "status": "completed",
                "is_malicious": true, "confidence_score": 0.9,
            });
            let mut conn = self.state.redis.connection_pool.clone();
            let _: () = redis::cmd("PUBLISH")
                .arg("events:analysis_completed")
                .arg(event.to_string())
                .query_async(&mut conn)
                .await
                .unwrap();
        }

        /// Finishes `hidden`, then `own`. Events arrive in order, so if the
        /// first one through is `own`, none of `hidden` were sent.
        async fn assert_only_sees(&self, socket: &mut Socket, own: Uuid, hidden: &[Uuid]) {
            for id in hidden {
                self.finish(*id).await;
            }
            self.finish(own).await;
            assert_eq!(next_scan(socket).await, own);
        }
    }

    async fn next(socket: &mut Socket) -> serde_json::Value {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
                .await
                .expect("no message within 5s")
                .expect("socket closed")
                .unwrap();
            if let WsMessage::Text(text) = message {
                return serde_json::from_str(&text).unwrap();
            }
        }
    }

    /// The scan the next event is about. Other tests share the Redis, and
    /// their scans must not show up here either.
    async fn next_scan(socket: &mut Socket) -> Uuid {
        let event = next(socket).await;
        assert_eq!(event["type"], "analysis_completed");
        event["data"]["submissionId"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    macro_rules! gateway {
        () => {
            match Gateway::start().await {
                Some(gateway) => gateway,
                None => {
                    eprintln!("skipping: REDIS_URL or DATABASE_URL not set");
                    return;
                }
            }
        };
    }

    #[tokio::test]
    async fn another_persons_scans_never_reach_a_signed_in_connection() {
        let g = gateway!();
        let (alice, bob, carol) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let team = g.team(&[bob, carol]).await;
        let hidden = [
            g.scan(bob, None, false).await,
            g.scan(bob, Some(team), false).await,
            // Alice could open these with the link, but the feed must not
            // hand her the link.
            g.scan(bob, None, true).await,
            g.scan(Uuid::nil(), None, false).await,
        ];
        let own = g.scan(alice, None, false).await;
        let mut socket = g.tab(alice).await;
        g.assert_only_sees(&mut socket, own, &hidden).await;

        // The team's scan does reach a teammate.
        let mut socket = g.tab(carol).await;
        g.assert_only_sees(&mut socket, hidden[1], &[hidden[0], own])
            .await;
    }

    #[tokio::test]
    async fn a_signed_out_visitor_gets_only_the_scan_they_name_if_they_may_open_it() {
        let g = gateway!();
        let owner = Uuid::new_v4();
        assert_eq!(g.connect("/ws", &[]).await.err(), Some(401));
        assert_eq!(g.connect("/ws", &[("origin", SITE)]).await.err(), Some(401));

        let anonymous = g.scan(Uuid::nil(), None, false).await;
        let other = g.scan(Uuid::nil(), None, false).await;
        let path = format!("/ws?submissionId={anonymous}");
        let mut socket = g.connect(&path, &[("origin", SITE)]).await.unwrap();
        g.assert_only_sees(&mut socket, anonymous, &[other]).await;

        // Naming a private scan gets nothing until its owner shares it, and
        // nothing again once they stop.
        let private = g.scan(owner, None, false).await;
        let path = format!("/ws?submissionId={private}");
        let mut socket = g.connect(&path, &[]).await.unwrap();
        g.finish(private).await;
        assert_silent(&mut socket).await;
        share(&g, private, true).await;
        g.finish(private).await;
        assert_eq!(next_scan(&mut socket).await, private);
        share(&g, private, false).await;
        g.finish(private).await;
        assert_silent(&mut socket).await;
    }

    async fn share(g: &Gateway, scan: Uuid, on: bool) {
        sqlx::query("UPDATE submissions SET shared_by_link = $2 WHERE id = $1")
            .bind(scan)
            .bind(on)
            .execute(g.state.db.pool())
            .await
            .unwrap();
    }

    async fn assert_silent(socket: &mut Socket) {
        let got = tokio::time::timeout(Duration::from_millis(500), next(socket)).await;
        assert!(got.is_err(), "unexpected event: {got:?}");
    }

    #[tokio::test]
    async fn leaving_a_team_stops_its_events_on_an_open_connection() {
        let g = gateway!();
        let (owner, member) = (Uuid::new_v4(), Uuid::new_v4());
        let team = g.team(&[owner, member]).await;
        let shared = g.scan(owner, Some(team), false).await;
        let own = g.scan(member, None, false).await;
        let mut socket = g.tab(member).await;
        g.finish(shared).await;
        assert_eq!(next_scan(&mut socket).await, shared);

        sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
            .bind(team)
            .bind(member)
            .execute(g.state.db.pool())
            .await
            .unwrap();
        g.assert_only_sees(&mut socket, own, &[shared]).await;
    }

    #[tokio::test]
    async fn other_sites_cannot_use_a_visitors_session() {
        let g = gateway!();
        let user = Uuid::new_v4();
        let cookie = g.cookie(user, "user");
        let evil = [("origin", "https://evil.example"), ("cookie", &*cookie)];
        assert_eq!(g.connect("/ws", &evil).await.err(), Some(403));
        // Browsers always send Origin, so a cookie without one isn't trusted.
        assert_eq!(
            g.connect("/ws", &[("cookie", &cookie)]).await.err(),
            Some(401)
        );
    }

    #[tokio::test]
    async fn a_team_key_gets_its_teams_scans_until_it_is_revoked() {
        let g = gateway!();
        let owner = Uuid::new_v4();
        let team = g.team(&[owner]).await;
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'x')",
        )
        .bind(owner)
        .bind(format!("feed-{owner}"))
        .bind(format!("feed-{owner}@example.test"))
        .execute(g.state.db.pool())
        .await
        .unwrap();
        let key = api_key::generate();
        sqlx::query(
            "INSERT INTO api_keys (id, user_id, name, key_hash, key_prefix, permissions, is_active, organization_id)
             VALUES ($1, $2, 'feed', $3, $4, ARRAY['read'], TRUE, $5)",
        )
        .bind(Uuid::new_v4())
        .bind(owner)
        .bind(api_key::hash(&key))
        .bind(api_key::display_prefix(&key))
        .bind(team)
        .execute(g.state.db.pool())
        .await
        .unwrap();
        let teams = g.scan(owner, Some(team), false).await;
        let personal = g.scan(owner, None, false).await;

        // Scripts may send any Origin; the key is what counts.
        let headers = [("x-api-key", &*key), ("origin", "http://script")];
        let mut socket = g.connect("/ws", &headers).await.unwrap();
        g.assert_only_sees(&mut socket, teams, &[personal]).await;

        sqlx::query("UPDATE api_keys SET is_active = FALSE WHERE user_id = $1")
            .bind(owner)
            .execute(g.state.db.pool())
            .await
            .unwrap();
        let closed = tokio::time::timeout(RECHECK * 3, async {
            while let Some(Ok(message)) = socket.next().await {
                if message.is_close() {
                    break;
                }
            }
        });
        assert!(closed.await.is_ok(), "a revoked key keeps its connection");
        assert_eq!(g.connect("/ws", &headers).await.err(), Some(401));
    }
}
