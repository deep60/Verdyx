use axum::{
    body::Body,
    extract::{FromRequestParts, OriginalUri, State},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::api_key;
use crate::models::error::ApiError;
use crate::AppState;

/// JWT Claims structure.
///
/// Fields are tolerant of tokens minted by `user-service` (the auth authority
/// under the microservices design), which omit `role`/`nbf`/`jti` and instead
/// carry `is_admin`/`username`/`token_type`. `#[serde(default)]` lets a single
/// validator accept tokens from either source as long as the JWT secret matches.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,     // Subject (user ID) — decodes from a UUID string
    pub email: String, // User email
    #[serde(default = "default_role")]
    pub role: String, // User role (gateway-minted tokens)
    pub exp: i64,      // Expiration time
    #[serde(default)]
    pub iat: i64, // Issued at
    #[serde(default)]
    pub nbf: i64, // Not before
    #[serde(default)]
    pub jti: String, // JWT ID
    #[serde(default)]
    pub is_admin: bool, // Admin flag (user-service tokens)
    #[serde(default)]
    pub username: String, // Username (user-service tokens)
    #[serde(default)]
    pub token_type: String, // "access" | "refresh" (user-service tokens)
    /// Set only for a request made with a team API key: the team it acts for.
    /// Never read from a token.
    #[serde(skip)]
    pub org_id: Option<Uuid>,
    /// The team whose SSO this session came through, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_team: Option<Uuid>,
    /// Teams this person is in but can't use yet, because they require
    /// two-factor (`services::team_lock`). Set per request, never from a token.
    #[serde(skip)]
    pub locked_teams: Vec<Uuid>,
}

fn default_role() -> String {
    "user".to_string()
}

impl Claims {
    pub fn new(user_id: Uuid, email: String, role: String, expires_in_hours: i64) -> Self {
        let now = Utc::now();
        let expiration = now + Duration::hours(expires_in_hours);

        Self {
            sub: user_id,
            is_admin: role == "admin",
            email,
            role,
            exp: expiration.timestamp(),
            iat: now.timestamp(),
            nbf: now.timestamp(),
            jti: Uuid::new_v4().to_string(),
            username: String::new(),
            token_type: "access".to_string(),
            org_id: None,
            sso_team: None,
            locked_teams: Vec::new(),
        }
    }

    pub fn is_expired(&self) -> bool {
        Utc::now().timestamp() > self.exp
    }

    pub fn is_valid_now(&self) -> bool {
        let now = Utc::now().timestamp();
        now >= self.nbf && now < self.exp
    }
}

/// JWT token generation and validation
pub struct JwtService {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    validation: Validation,
}

impl JwtService {
    pub fn new(secret: &str) -> Self {
        let encoding_key = EncodingKey::from_secret(secret.as_bytes());
        let decoding_key = DecodingKey::from_secret(secret.as_bytes());
        let validation = Validation::default();

        Self {
            encoding_key,
            decoding_key,
            validation,
        }
    }

    pub fn generate_token(&self, claims: &Claims) -> Result<String, ApiError> {
        encode(&Header::default(), claims, &self.encoding_key)
            .map_err(|e| ApiError::Internal(format!("Failed to generate token: {e}")))
    }

    pub fn validate_token(&self, token: &str) -> Result<Claims, ApiError> {
        let claims = decode::<Claims>(token, &self.decoding_key, &self.validation)
            .map(|data| data.claims)
            .map_err(|e| ApiError::Unauthorized(format!("Invalid token: {e}")))?;

        // user-service mints both access and refresh tokens with the same
        // secret; only access tokens may authorize API requests.
        if claims.token_type == "refresh" {
            return Err(ApiError::Unauthorized(
                "Refresh token cannot be used for authorization".to_string(),
            ));
        }

        Ok(claims)
    }

    pub fn refresh_token(&self, old_claims: &Claims) -> Result<String, ApiError> {
        // Create new claims with extended expiration
        let new_claims = Claims::new(
            old_claims.sub,
            old_claims.email.clone(),
            old_claims.role.clone(),
            24, // 24 hours
        );

        self.generate_token(&new_claims)
    }
}

/// Session cookies set for the web app. HttpOnly, so page scripts never see them.
pub const ACCESS_COOKIE: &str = "verdyx_access";
pub const REFRESH_COOKIE: &str = "verdyx_refresh";
const REFRESH_COOKIE_PATH: &str = "/api/v1/auth";

/// The web app sends this header on every API request. A page can only add a
/// custom header to a cross-origin request after a CORS preflight, which the
/// origin allow-list gates, so session cookies count only when it is present.
/// That stops other sites from riding a logged-in user's cookies (CSRF).
pub const WEB_CLIENT_HEADER: &str = "x-verdyx-client";

/// Whether the request comes from the Verdyx web app.
pub fn is_web_client(headers: &HeaderMap) -> bool {
    headers.contains_key(WEB_CLIENT_HEADER)
}

/// Value of the named cookie, if the request carries it.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
}

/// The caller's access token: a Bearer header, or the session cookie on a web
/// app request.
pub fn request_token(headers: &HeaderMap) -> Option<String> {
    if let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
    {
        return Some(token.to_string());
    }
    if is_web_client(headers) {
        return cookie(headers, ACCESS_COOKIE).map(str::to_string);
    }
    None
}

/// The refresh token a web app request carries in its cookie.
pub fn request_refresh_token(headers: &HeaderMap) -> Option<String> {
    is_web_client(headers)
        .then(|| cookie(headers, REFRESH_COOKIE).map(str::to_string))
        .flatten()
}

/// Set-Cookie headers that start a web session.
pub fn session_cookies(access_token: &str, refresh_token: &str, expires_in: i64) -> HeaderMap {
    let refresh_days: i64 = std::env::var("REFRESH_TOKEN_EXPIRY_DAYS")
        .ok()
        .and_then(|d| d.parse().ok())
        .unwrap_or(30);
    let mut headers = HeaderMap::new();
    for cookie in [
        format!(
            "{ACCESS_COOKIE}={access_token}; Path=/; Max-Age={expires_in}; HttpOnly; Secure; SameSite=Lax"
        ),
        format!(
            "{REFRESH_COOKIE}={refresh_token}; Path={REFRESH_COOKIE_PATH}; Max-Age={}; HttpOnly; Secure; SameSite=Strict",
            refresh_days * 86_400
        ),
    ] {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            headers.append(header::SET_COOKIE, value);
        }
    }
    headers
}

/// Set-Cookie headers that end a web session.
pub fn clear_session_cookies() -> HeaderMap {
    let mut headers = HeaderMap::new();
    for cookie in [
        format!("{ACCESS_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"),
        format!(
            "{REFRESH_COOKIE}=; Path={REFRESH_COOKIE_PATH}; Max-Age=0; HttpOnly; Secure; SameSite=Strict"
        ),
    ] {
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_str(&cookie).expect("static cookie is a valid header"),
        );
    }
    headers
}

/// The full path of a request, even inside a nested router.
fn full_path(request: &Request<Body>) -> String {
    request
        .extensions()
        .get::<OriginalUri>()
        .map(|u| u.path().to_string())
        .unwrap_or_else(|| request.uri().path().to_string())
}

fn denied(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

/// Finds the teams locked for this caller. If that can't be checked the
/// request is refused, rather than let into a team it shouldn't see.
async fn find_locks(state: &AppState, claims: &mut Claims) -> Result<(), Box<Response>> {
    if claims.org_id.is_some() {
        return Ok(()); // a team key acts for the team
    }
    claims.locked_teams =
        crate::services::team_lock::locked_teams(state.db.pool(), claims.sub, claims.sso_team)
            .await
            .map_err(|e| {
                tracing::error!("Team lock lookup failed: {}", e);
                Box::new(denied(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "couldn't check your access; try again",
                ))
            })?;
    Ok(())
}

/// Authenticate a request that carries an API key and check its scopes.
/// `Err` is the response to send instead.
async fn authenticate_api_key(
    state: &AppState,
    request: &mut Request<Body>,
    key: &str,
) -> Result<(), Box<Response>> {
    let found = api_key::authenticate(state, key).await.map_err(|e| {
        tracing::error!("API key lookup failed: {}", e);
        Box::new(denied(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not check the API key",
        ))
    })?;
    let Some((mut claims, auth)) = found else {
        return Err(Box::new(denied(
            StatusCode::UNAUTHORIZED,
            "invalid, revoked or expired API key",
        )));
    };
    let path = full_path(request);
    if let Err(why) = api_key::allows(request.method(), &path, &auth.scopes, auth.org_id.is_some())
    {
        return Err(Box::new(denied(StatusCode::FORBIDDEN, why)));
    }
    find_locks(state, &mut claims).await?;
    request.extensions_mut().insert(claims);
    request.extensions_mut().insert(auth);
    Ok(())
}

/// Authentication middleware: a session (Bearer or cookie) or an API key.
pub async fn auth_middleware(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    if let Some(key) = api_key::from_headers(request.headers()) {
        return Ok(
            match authenticate_api_key(&state, &mut request, &key).await {
                Ok(()) => next.run(request).await,
                Err(response) => *response,
            },
        );
    }
    match request_token(request.headers()) {
        Some(bearer) => {
            let jwt_service = JwtService::new(&state.config.security.jwt_secret);
            match jwt_service.validate_token(&bearer) {
                Ok(mut claims) => {
                    if let Err(response) = find_locks(&state, &mut claims).await {
                        return Ok(*response);
                    }
                    request.extensions_mut().insert(claims);
                    Ok(next.run(request).await)
                }
                Err(_) => Err(StatusCode::UNAUTHORIZED),
            }
        }
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Optional authentication: anonymous requests pass through. A request that
/// presents an API key must present a valid one, so a typo isn't silently
/// treated as anonymous.
pub async fn optional_auth_middleware(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if let Some(key) = api_key::from_headers(request.headers()) {
        return match authenticate_api_key(&state, &mut request, &key).await {
            Ok(()) => next.run(request).await,
            Err(response) => *response,
        };
    }
    if let Some(bearer) = request_token(request.headers()) {
        let jwt_service = JwtService::new(&state.config.security.jwt_secret);

        if let Ok(mut claims) = jwt_service.validate_token(&bearer) {
            if let Err(response) = find_locks(&state, &mut claims).await {
                return *response;
            }
            request.extensions_mut().insert(claims);
        }
    }

    next.run(request).await
}

/// Admin role middleware (must be used after auth_middleware)
pub async fn require_admin(request: Request<Body>, next: Next) -> Result<Response, StatusCode> {
    let claims = request
        .extensions()
        .get::<Claims>()
        .ok_or(StatusCode::UNAUTHORIZED)?;

    if claims.role != "admin" && claims.role != "moderator" && !claims.is_admin {
        return Err(StatusCode::FORBIDDEN);
    }

    Ok(next.run(request).await)
}

/// Extractor for authenticated user claims
impl<S> FromRequestParts<S> for Claims
where
    S: Send + Sync,
{
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Claims>()
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)
    }
}

impl<S> axum::extract::OptionalFromRequestParts<S> for Claims
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Claims>().cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::Algorithm;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn bearer_header_wins_over_cookie() {
        let h = headers(&[
            ("authorization", "Bearer from-header"),
            ("cookie", "verdyx_access=from-cookie"),
            (WEB_CLIENT_HEADER, "web"),
        ]);
        assert_eq!(request_token(&h).as_deref(), Some("from-header"));
    }

    #[test]
    fn session_cookie_counts_only_for_web_app_requests() {
        let cookie_only = headers(&[("cookie", "theme=dark; verdyx_access=abc.def")]);
        assert_eq!(request_token(&cookie_only), None);

        let web = headers(&[
            ("cookie", "theme=dark; verdyx_access=abc.def"),
            (WEB_CLIENT_HEADER, "web"),
        ]);
        assert_eq!(request_token(&web).as_deref(), Some("abc.def"));
        assert_eq!(request_refresh_token(&web), None);
    }

    #[test]
    fn session_cookies_are_http_only_and_cleared_on_logout() {
        let set = session_cookies("acc", "ref", 3600);
        let values: Vec<_> = set
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(values.len(), 2);
        for v in &values {
            assert!(v.contains("HttpOnly") && v.contains("Secure"), "{v}");
        }
        assert!(values[0].starts_with("verdyx_access=acc;") && values[0].contains("Max-Age=3600"));
        assert!(values[1].contains("Path=/api/v1/auth") && values[1].contains("SameSite=Strict"));

        for v in clear_session_cookies().get_all(header::SET_COOKIE) {
            assert!(v.to_str().unwrap().contains("Max-Age=0"));
        }
    }

    #[test]
    fn test_claims_creation() {
        let claims = Claims::new(
            Uuid::new_v4(),
            "test@example.com".to_string(),
            "user".to_string(),
            24,
        );

        assert!(!claims.is_expired());
        assert!(claims.is_valid_now());
    }

    #[test]
    fn test_jwt_service() {
        let jwt_service = JwtService::new("test_secret_key_at_least_32_chars");
        let claims = Claims::new(
            Uuid::new_v4(),
            "test@example.com".to_string(),
            "user".to_string(),
            24,
        );

        let token = jwt_service.generate_token(&claims).unwrap();
        assert!(!token.is_empty());

        let validated_claims = jwt_service.validate_token(&token).unwrap();
        assert_eq!(validated_claims.email, "test@example.com");
    }

    /// The gateway must accept access tokens minted by user-service, which use
    /// a different claim shape (no role/nbf/jti; carries is_admin/token_type).
    #[test]
    fn test_validates_user_service_token_shape() {
        use jsonwebtoken::{encode, EncodingKey, Header};

        #[derive(serde::Serialize)]
        struct UsClaims {
            sub: String,
            email: String,
            username: String,
            is_admin: bool,
            exp: i64,
            iat: i64,
            token_type: String,
        }

        let secret = "shared_secret_at_least_32_chars_long";
        let uid = Uuid::new_v4();
        let us = UsClaims {
            sub: uid.to_string(),
            email: "u@example.com".to_string(),
            username: "u".to_string(),
            is_admin: true,
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            iat: Utc::now().timestamp(),
            token_type: "access".to_string(),
        };
        let token = encode(
            &Header::default(),
            &us,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap();

        let claims = JwtService::new(secret).validate_token(&token).unwrap();
        assert_eq!(claims.sub, uid);
        assert_eq!(claims.email, "u@example.com");
        assert!(claims.is_admin);
        assert_eq!(claims.role, "user"); // defaulted when absent
    }

    /// Refresh tokens (token_type = "refresh") must not authorize requests.
    #[test]
    fn test_rejects_refresh_token() {
        use jsonwebtoken::{encode, EncodingKey, Header};

        #[derive(serde::Serialize)]
        struct UsClaims {
            sub: String,
            email: String,
            exp: i64,
            token_type: String,
        }

        let secret = "shared_secret_at_least_32_chars_long";
        let us = UsClaims {
            sub: Uuid::new_v4().to_string(),
            email: "u@example.com".to_string(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            token_type: "refresh".to_string(),
        };
        let token = encode(
            &Header::default(),
            &us,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap();

        assert!(JwtService::new(secret).validate_token(&token).is_err());
    }

    const TEST_SECRET: &str = "test_secret_key_for_testing_only";

    // Minted by this code while it was on jsonwebtoken 9.3.1, signed with
    // TEST_SECRET and expiring in 2126. Do not regenerate them: they prove that
    // tokens issued before the upgrade to 10.x stay valid.
    const GATEWAY_TOKEN_9_3: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMTExMTExMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEiLCJlbWFpbCI6ImdhdGV3YXlAZXhhbXBsZS5jb20iLCJyb2xlIjoidXNlciIsImV4cCI6NDk0NzE0NDkxNCwiaWF0IjoxNzkzNTQ0OTE0LCJuYmYiOjE3OTM1NDQ5MTQsImp0aSI6Ijg2NWI1ZmUyLTM1MTMtNDI2ZC04NTNjLTc0ZWZjYmJiODg5OCIsImlzX2FkbWluIjpmYWxzZSwidXNlcm5hbWUiOiIiLCJ0b2tlbl90eXBlIjoiYWNjZXNzIn0.NSm0MhvNmd22CyFzamiO7rL-OAnXKC4izXz50_mk1sA"; // gitleaks:allow
    const USER_SERVICE_ACCESS_TOKEN_9_3: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMTExMTExMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEiLCJlbWFpbCI6InVzZXJAZXhhbXBsZS5jb20iLCJ1c2VybmFtZSI6ImZpeHR1cmUiLCJpc19hZG1pbiI6ZmFsc2UsImV4cCI6NDk0NzE0NTA3NywiaWF0IjoxNzkzNTQ1MDc3LCJ0b2tlbl90eXBlIjoiYWNjZXNzIn0.a-o2vEyBvgTpjdhyXM3UZqVGGq9flKjlY7VpiPMNwT8"; // gitleaks:allow
    const USER_SERVICE_REFRESH_TOKEN_9_3: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMTExMTExMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEiLCJlbWFpbCI6InVzZXJAZXhhbXBsZS5jb20iLCJ1c2VybmFtZSI6ImZpeHR1cmUiLCJpc19hZG1pbiI6ZmFsc2UsImV4cCI6NDk0NzE0NTA3NywiaWF0IjoxNzkzNTQ1MDc3LCJ0b2tlbl90eXBlIjoicmVmcmVzaCJ9.Tk35zi1RYDdWYjRCn0NyftenUcrO1a68bz6i8zKGFyc"; // gitleaks:allow

    fn sign(claims: &serde_json::Value, secret: &str) -> String {
        encode(
            &Header::default(),
            claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    fn valid_claims() -> serde_json::Value {
        serde_json::json!({
            "sub": Uuid::new_v4().to_string(),
            "email": "u@example.com",
            "exp": (Utc::now() + Duration::hours(1)).timestamp(),
        })
    }

    #[test]
    fn test_accepts_tokens_issued_before_upgrade() {
        let service = JwtService::new(TEST_SECRET);

        let gateway = service.validate_token(GATEWAY_TOKEN_9_3).unwrap();
        assert_eq!(gateway.email, "gateway@example.com");
        assert_eq!(gateway.role, "user");
        assert_eq!(gateway.token_type, "access");

        let user_service = service
            .validate_token(USER_SERVICE_ACCESS_TOKEN_9_3)
            .unwrap();
        assert_eq!(user_service.email, "user@example.com");
        assert_eq!(user_service.username, "fixture");
        assert_eq!(user_service.token_type, "access");

        assert!(service
            .validate_token(USER_SERVICE_REFRESH_TOKEN_9_3)
            .is_err());
    }

    /// Claims of the wrong JSON type (GHSA-h395-gr6q-cpjc) must be rejected,
    /// not treated as absent.
    #[test]
    fn test_rejects_claims_of_wrong_type() {
        let service = JwtService::new(TEST_SECRET);
        assert!(service
            .validate_token(&sign(&valid_claims(), TEST_SECRET))
            .is_ok());

        let far_future = serde_json::json!("99999999999");
        for (claim, bad_value) in [
            ("exp", far_future.clone()),
            ("exp", serde_json::json!(null)),
            ("exp", serde_json::json!(true)),
            ("exp", serde_json::json!(9_999_999_999.5)),
            ("nbf", far_future),
            ("iat", serde_json::json!("now")),
            ("sub", serde_json::json!(1)),
            ("role", serde_json::json!(1)),
            ("is_admin", serde_json::json!("true")),
            ("token_type", serde_json::json!(["access"])),
        ] {
            let mut claims = valid_claims();
            claims[claim] = bad_value.clone();
            assert!(
                service.validate_token(&sign(&claims, TEST_SECRET)).is_err(),
                "accepted {claim} = {bad_value}"
            );
        }
    }

    #[test]
    fn test_rejects_token_without_exp() {
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("exp");
        assert!(JwtService::new(TEST_SECRET)
            .validate_token(&sign(&claims, TEST_SECRET))
            .is_err());
    }

    #[test]
    fn test_rejects_expired_token() {
        let mut claims = valid_claims();
        claims["exp"] = (Utc::now() - Duration::hours(1)).timestamp().into();
        assert!(JwtService::new(TEST_SECRET)
            .validate_token(&sign(&claims, TEST_SECRET))
            .is_err());
    }

    #[test]
    fn test_rejects_token_signed_with_another_key() {
        let token = sign(&valid_claims(), "another_secret_key_of_the_same_size");
        assert!(JwtService::new(TEST_SECRET).validate_token(&token).is_err());
    }

    #[test]
    fn test_rejects_token_signed_with_another_algorithm() {
        let token = encode(
            &Header::new(Algorithm::HS512),
            &valid_claims(),
            &EncodingKey::from_secret(TEST_SECRET.as_bytes()),
        )
        .unwrap();
        assert!(JwtService::new(TEST_SECRET).validate_token(&token).is_err());
    }

    /// The advisory's proof of concept: it passes on jsonwebtoken < 10.3, so it
    /// fails here if the library is ever downgraded. Verdyx does not enable
    /// `validate_nbf` itself; this pins the library behaviour, not ours.
    #[test]
    fn test_library_rejects_wrong_type_nbf_when_validated() {
        let mut claims = valid_claims();
        claims["nbf"] = "99999999999".into();

        let mut validation = Validation::default();
        validation.validate_nbf = true;

        assert!(decode::<serde_json::Value>(
            &sign(&claims, TEST_SECRET),
            &DecodingKey::from_secret(TEST_SECRET.as_bytes()),
            &validation,
        )
        .is_err());
    }
}
