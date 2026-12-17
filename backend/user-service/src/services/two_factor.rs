//! Two-factor sign-in: authenticator-app codes (TOTP) and recovery codes.
//!
//! - Codes: 6 digits, 30-second steps, SHA-1 (what every authenticator app
//!   reads). The step before and after are accepted for clock drift, and a
//!   step is never accepted twice: the caller stores the last one used.
//! - The secret is stored sealed with AES-256-GCM, key derived from
//!   `TWO_FACTOR_ENCRYPTION_KEY`, or else the JWT signing key (the same
//!   scheme as the gateway's destination credentials).
//! - Recovery codes are stored as SHA-256 hashes and work once each.

use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use totp_lite::{totp_custom, Sha1};

/// Seconds per code.
pub const STEP_SECS: u64 = 30;
/// Letters and digits that can't be misread (no 0/o, 1/l/i).
pub const RECOVERY_ALPHABET: &str = "23456789abcdefghjkmnpqrstuvwxyz";
pub const RECOVERY_CODES: usize = 10;

/// Seals and opens stored secrets. With `TWO_FACTOR_ENCRYPTION_KEY` set,
/// secrets sealed earlier with the JWT-derived key still open, and are
/// re-sealed with the new key on their next use.
pub struct SecretKey {
    key: LessSafeKey,
    fallback: Option<LessSafeKey>,
}

impl SecretKey {
    pub fn from_jwt_secret(jwt_secret: &str) -> Self {
        let jwt = Self::derive(jwt_secret.as_bytes());
        match std::env::var("TWO_FACTOR_ENCRYPTION_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            Some(own) => Self::with_fallback(Self::derive(own.as_bytes()), jwt),
            None => jwt,
        }
    }

    /// Seals with `key`; opens with `key`, else `older`.
    pub fn with_fallback(key: SecretKey, older: SecretKey) -> Self {
        Self {
            key: key.key,
            fallback: Some(older.key),
        }
    }

    pub fn derive(ikm: &[u8]) -> Self {
        let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"verdyx-two-factor-v1");
        let prk = salt.extract(ikm);
        let okm = prk
            .expand(&[b"two-factor"], &AES_256_GCM)
            .expect("HKDF output length matches AES-256");
        let key: UnboundKey = okm.into();
        Self {
            key: LessSafeKey::new(key),
            fallback: None,
        }
    }

    /// `v1:<base64(nonce || ciphertext || tag)>`
    pub fn seal(&self, plain: &str) -> String {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("system randomness");
        let mut buf = plain.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf)
            .expect("AES-GCM seal");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        format!(
            "v1:{}",
            base64::engine::general_purpose::STANDARD.encode(out)
        )
    }

    /// The plain secret. A value without `v1:` is a secret stored before
    /// sealing existed, returned as it is so it can be re-sealed.
    pub fn open(&self, stored: &str) -> Option<String> {
        self.open_checked(stored).map(|(plain, _)| plain)
    }

    /// The plain secret, and whether it should be sealed again with the
    /// current key (it was plain, or sealed with the older key).
    pub fn open_checked(&self, stored: &str) -> Option<(String, bool)> {
        let Some(sealed) = stored.strip_prefix("v1:") else {
            return Some((stored.to_string(), true));
        };
        let raw = base64::engine::general_purpose::STANDARD
            .decode(sealed)
            .ok()?;
        if raw.len() < NONCE_LEN {
            return None;
        }
        if let Some(plain) = open_with(&self.key, &raw) {
            return Some((plain, false));
        }
        let plain = open_with(self.fallback.as_ref()?, &raw)?;
        Some((plain, true))
    }
}

fn open_with(key: &LessSafeKey, raw: &[u8]) -> Option<String> {
    let (nonce, rest) = raw.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let mut buf = rest.to_vec();
    let plain = key.open_in_place(nonce, Aad::empty(), &mut buf).ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

/// Google and GitHub sign-in are refused while two-factor is on (they'd skip
/// the code). A team's own SSO is allowed: its identity provider handles
/// the second factor.
pub fn provider_allowed(provider: &str, two_factor_on: bool) -> bool {
    !two_factor_on || provider == "sso"
}

/// Takes one attempt from a limit before checking anything, so parallel
/// requests can't all slip under it. False once `limit` are taken in the
/// window. If Redis is down, allows it.
pub async fn reserve_attempt(
    conn: &mut redis::aio::ConnectionManager,
    key: &str,
    limit: i64,
    window_secs: i64,
) -> bool {
    use redis::AsyncCommands;
    match conn.incr::<_, _, i64>(key, 1).await {
        Ok(n) => {
            if n == 1 {
                let _ = conn.expire::<_, ()>(key, window_secs).await;
            }
            if n > limit {
                // A refused request isn't an attempt: keep the count at the limit.
                let _ = conn.decr::<_, _, i64>(key, 1).await;
                return false;
            }
            true
        }
        Err(e) => {
            tracing::warn!("attempt limit unavailable: {e}");
            true
        }
    }
}

/// Gives back an attempt that didn't fail.
pub async fn release_attempt(conn: &mut redis::aio::ConnectionManager, key: &str) {
    use redis::AsyncCommands;
    let _ = conn.decr::<_, _, i64>(key, 1).await;
}

/// A new secret: 20 random bytes, base32 as authenticator apps expect.
pub fn new_secret() -> String {
    let mut bytes = [0u8; 20];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("system randomness");
    base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &bytes)
}

/// The link an authenticator app reads from the QR code.
pub fn otpauth_url(account: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/Verdyx:{}?secret={secret}&issuer=Verdyx",
        urlencoding::encode(account)
    )
}

/// The otpauth link as an SVG QR code, for the setup screen.
pub fn qr_svg(url: &str) -> String {
    match qrcode::QrCode::new(url.as_bytes()) {
        Ok(code) => code
            .render::<qrcode::render::svg::Color>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .build(),
        Err(_) => String::new(),
    }
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The time step `code` matches (now, one before or one after), if it's
/// later than `last_step`. Spaces are ignored; anything but 6 digits fails.
pub fn check_code(secret_b32: &str, code: &str, now: u64, last_step: Option<i64>) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret_b32)?;
    let current = (now / STEP_SECS) as i64;
    let mut found = None;
    // Check every candidate, so the time taken doesn't say which matched.
    for step in [current - 1, current, current + 1] {
        if step < 0 {
            continue;
        }
        let expected = totp_custom::<Sha1>(STEP_SECS, 6, &bytes, step as u64 * STEP_SECS);
        if same(expected.as_bytes(), code.as_bytes()) && last_step.is_none_or(|l| step > l) {
            found = Some(step);
        }
    }
    found
}

/// Ten recovery codes, shown as `xxxxx-xxxxx`.
pub fn new_recovery_codes() -> Vec<String> {
    let alphabet = RECOVERY_ALPHABET.as_bytes();
    let rng = SystemRandom::new();
    let mut codes = Vec::with_capacity(RECOVERY_CODES);
    while codes.len() < RECOVERY_CODES {
        let mut raw = [0u8; 10];
        rng.fill(&mut raw).expect("system randomness");
        // 31 letters: reject bytes past the last whole multiple to stay uniform.
        if raw.iter().any(|b| *b as usize >= 31 * 8) {
            continue;
        }
        let s: String = raw
            .iter()
            .map(|b| alphabet[*b as usize % alphabet.len()] as char)
            .collect();
        let code = format!("{}-{}", &s[..5], &s[5..]);
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    codes
}

/// Lowercase, without dashes or spaces.
pub fn normalise_recovery(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Hex SHA-256 of the normalised code.
pub fn hash_recovery(s: &str) -> String {
    hex::encode(ring::digest::digest(
        &ring::digest::SHA256,
        normalise_recovery(s).as_bytes(),
    ))
}

// ─── Storage ─────────────────────────────────────────────────────────────

use sqlx::PgPool;
use uuid::Uuid;

use crate::models::{UserError, UserResult};

/// What a person offers in place of a code.
#[derive(Debug, Clone)]
pub enum Proof {
    Code(String),
    Recovery(String),
}

/// Which kind of proof was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Used {
    Code,
    Recovery,
}

impl Used {
    pub fn as_str(self) -> &'static str {
        match self {
            Used::Code => "code",
            Used::Recovery => "recovery",
        }
    }
}

pub const INVALID: &str = "Invalid two-factor code";
/// The sign-in error when the password was right and a code is needed.
pub const TWO_FACTOR_REQUIRED: &str = "two_factor_required";

/// What a sign-in offers: a code first, else a recovery code; blanks count
/// as nothing.
pub fn login_proof(code: Option<String>, recovery: Option<String>) -> Option<Proof> {
    match (code, recovery) {
        (Some(c), _) if !c.trim().is_empty() => Some(Proof::Code(c)),
        (_, Some(r)) if !r.trim().is_empty() => Some(Proof::Recovery(r)),
        _ => None,
    }
}

fn db(e: sqlx::Error) -> UserError {
    UserError::DatabaseError(e.to_string())
}

fn now() -> u64 {
    chrono::Utc::now().timestamp() as u64
}

async fn row(pool: &PgPool, user: Uuid) -> UserResult<(bool, Option<String>, Option<i64>)> {
    sqlx::query_as(
        "SELECT two_factor_enabled, two_factor_secret, two_factor_last_step FROM users WHERE id = $1",
    )
    .bind(user)
    .fetch_optional(pool)
    .await
    .map_err(db)?
    .ok_or(UserError::NotFound)
}

/// Starts setup: a new secret, stored sealed until a code confirms it.
/// Refused while two-factor is on, so a live secret is never replaced.
pub async fn begin_setup(pool: &PgPool, key: &SecretKey, user: Uuid) -> UserResult<String> {
    let secret = new_secret();
    let done = sqlx::query(
        "UPDATE users SET two_factor_secret = $2, two_factor_last_step = NULL
         WHERE id = $1 AND NOT two_factor_enabled",
    )
    .bind(user)
    .bind(key.seal(&secret))
    .execute(pool)
    .await
    .map_err(db)?;
    if done.rows_affected() == 0 {
        row(pool, user).await?;
        return Err(UserError::Conflict("Two-factor is already on".into()));
    }
    Ok(secret)
}

/// Turns it on only if the secret the code was checked against is still the
/// stored one (a setup in another tab may have replaced it).
pub(crate) async fn turn_on(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user: Uuid,
    checked: &str,
    step: i64,
) -> UserResult<bool> {
    let on = sqlx::query(
        "UPDATE users SET two_factor_enabled = TRUE, two_factor_last_step = $2
         WHERE id = $1 AND NOT two_factor_enabled AND two_factor_secret = $3",
    )
    .bind(user)
    .bind(step)
    .bind(checked)
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    Ok(on.rows_affected() == 1)
}

async fn store_recovery_codes(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user: Uuid,
) -> UserResult<Vec<String>> {
    sqlx::query("DELETE FROM two_factor_recovery_codes WHERE user_id = $1")
        .bind(user)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    let codes = new_recovery_codes();
    for code in &codes {
        sqlx::query("INSERT INTO two_factor_recovery_codes (user_id, code_hash) VALUES ($1, $2)")
            .bind(user)
            .bind(hash_recovery(code))
            .execute(&mut **tx)
            .await
            .map_err(db)?;
    }
    Ok(codes)
}

/// Turns two-factor on once a code from the new secret checks out, and
/// returns the recovery codes (shown once).
pub async fn finish_setup(
    pool: &PgPool,
    key: &SecretKey,
    user: Uuid,
    code: &str,
) -> UserResult<Vec<String>> {
    let (enabled, stored, last) = row(pool, user).await?;
    if enabled {
        return Err(UserError::Conflict("Two-factor is already on".into()));
    }
    let stored =
        stored.ok_or_else(|| UserError::ValidationError("Start two-factor setup first".into()))?;
    let secret = key
        .open(&stored)
        .ok_or_else(|| UserError::ValidationError("Start two-factor setup first".into()))?;
    let step = check_code(&secret, code, now(), last)
        .ok_or_else(|| UserError::AuthenticationError(INVALID.into()))?;
    let mut tx = pool.begin().await.map_err(db)?;
    if !turn_on(&mut tx, user, &stored, step).await? {
        return Err(UserError::Conflict(
            "Setup changed in another window. Start again.".into(),
        ));
    }
    let codes = store_recovery_codes(&mut tx, user).await?;
    tx.commit().await.map_err(db)?;
    Ok(codes)
}

/// Checks a code or spends a recovery code. A code's step is recorded so it
/// can't be used again; a secret stored before sealing is sealed now.
pub async fn verify(pool: &PgPool, key: &SecretKey, user: Uuid, proof: Proof) -> UserResult<Used> {
    let (enabled, stored, last) = row(pool, user).await?;
    if !enabled {
        return Err(UserError::ValidationError("Two-factor is off".into()));
    }
    match proof {
        Proof::Code(code) => {
            let stored = stored
                .ok_or_else(|| UserError::DatabaseError("two-factor secret missing".into()))?;
            let (secret, reseal) = key
                .open_checked(&stored)
                .ok_or_else(|| UserError::DatabaseError("two-factor secret unreadable".into()))?;
            let step = check_code(&secret, &code, now(), last)
                .ok_or_else(|| UserError::AuthenticationError(INVALID.into()))?;
            let resealed = reseal.then(|| key.seal(&secret));
            // Only one request can claim a step.
            let claimed = sqlx::query(
                "UPDATE users SET two_factor_last_step = $2,
                        two_factor_secret = COALESCE($3, two_factor_secret)
                 WHERE id = $1 AND (two_factor_last_step IS NULL OR two_factor_last_step < $2)",
            )
            .bind(user)
            .bind(step)
            .bind(resealed)
            .execute(pool)
            .await
            .map_err(db)?;
            if claimed.rows_affected() == 0 {
                return Err(UserError::AuthenticationError(INVALID.into()));
            }
            Ok(Used::Code)
        }
        Proof::Recovery(code) => {
            let spent = sqlx::query(
                "UPDATE two_factor_recovery_codes SET used_at = NOW()
                 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
            )
            .bind(user)
            .bind(hash_recovery(&code))
            .execute(pool)
            .await
            .map_err(db)?;
            if spent.rows_affected() == 0 {
                return Err(UserError::AuthenticationError(INVALID.into()));
            }
            Ok(Used::Recovery)
        }
    }
}

/// Turns two-factor off after a code or recovery code.
pub async fn turn_off(
    pool: &PgPool,
    key: &SecretKey,
    user: Uuid,
    proof: Proof,
) -> UserResult<Used> {
    let used = verify(pool, key, user, proof).await?;
    clear(pool, user).await?;
    Ok(used)
}

/// New recovery codes after a code or recovery code; the old ones stop working.
pub async fn regenerate(
    pool: &PgPool,
    key: &SecretKey,
    user: Uuid,
    proof: Proof,
) -> UserResult<Vec<String>> {
    verify(pool, key, user, proof).await?;
    let mut tx = pool.begin().await.map_err(db)?;
    let codes = store_recovery_codes(&mut tx, user).await?;
    tx.commit().await.map_err(db)?;
    Ok(codes)
}

/// Whether it's on, and how many recovery codes are left.
pub async fn status(pool: &PgPool, user: Uuid) -> UserResult<(bool, i64)> {
    let (enabled, _, _) = row(pool, user).await?;
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM two_factor_recovery_codes WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .map_err(db)?;
    Ok((enabled, if enabled { left } else { 0 }))
}

/// Turns two-factor off without proof, for the site admin.
pub async fn admin_reset(pool: &PgPool, user: Uuid) -> UserResult<()> {
    row(pool, user).await?;
    clear(pool, user).await
}

async fn clear(pool: &PgPool, user: Uuid) -> UserResult<()> {
    let mut tx = pool.begin().await.map_err(db)?;
    sqlx::query(
        "UPDATE users SET two_factor_enabled = FALSE, two_factor_secret = NULL,
                two_factor_last_step = NULL
         WHERE id = $1",
    )
    .bind(user)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    sqlx::query("DELETE FROM two_factor_recovery_codes WHERE user_id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use totp_lite::{totp_custom, Sha1};

    fn code_at(secret: &str, t: u64) -> String {
        let bytes = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret).unwrap();
        totp_custom::<Sha1>(STEP_SECS, 6, &bytes, t)
    }

    #[test]
    fn seal_then_open_round_trips_and_differs_each_time() {
        let key = SecretKey::derive(b"test key");
        let a = key.seal("JBSWY3DPEHPK3PXP");
        let b = key.seal("JBSWY3DPEHPK3PXP");
        assert!(a.starts_with("v1:") && a != b);
        assert_eq!(key.open(&a).as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(SecretKey::derive(b"other").open(&a), None);
    }

    #[test]
    fn open_passes_legacy_plain_secrets_through() {
        let key = SecretKey::derive(b"test key");
        assert_eq!(
            key.open("JBSWY3DPEHPK3PXP").as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
    }

    #[test]
    fn check_code_accepts_neighbouring_steps_once() {
        let secret = new_secret();
        let now = 1_797_500_000u64;
        let step = (now / STEP_SECS) as i64;
        assert_eq!(
            check_code(&secret, &code_at(&secret, now), now, None),
            Some(step)
        );
        // The same code again is refused.
        assert_eq!(
            check_code(&secret, &code_at(&secret, now), now, Some(step)),
            None
        );
        // The previous step still works if it wasn't used.
        assert_eq!(
            check_code(&secret, &code_at(&secret, now - 30), now, Some(step - 2)),
            Some(step - 1)
        );
        // Two steps away is too far.
        assert_eq!(
            check_code(&secret, &code_at(&secret, now - 60), now, None),
            None
        );
        assert_eq!(check_code(&secret, "12345", now, None), None);
        assert_eq!(check_code(&secret, "12a456", now, None), None);
        // Spaces people type are fine.
        let spaced = code_at(&secret, now);
        let spaced = format!("{} {}", &spaced[..3], &spaced[3..]);
        assert_eq!(check_code(&secret, &spaced, now, None), Some(step));
    }

    #[test]
    fn recovery_codes_are_ten_formatted_and_distinct() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), 10);
        let shaped = |c: &str| {
            c.len() == 11
                && c.as_bytes()[5] == b'-'
                && c.chars()
                    .enumerate()
                    .all(|(i, ch)| i == 5 || RECOVERY_ALPHABET.contains(ch))
        };
        assert!(codes.iter().all(|c| shaped(c)), "{codes:?}");
        assert!(!RECOVERY_ALPHABET.contains('l') && !RECOVERY_ALPHABET.contains('0'));
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), 10);
    }

    #[test]
    fn recovery_matching_ignores_case_dashes_and_spaces() {
        assert_eq!(normalise_recovery(" AB3CD-EF4GH "), "ab3cdef4gh");
        assert_eq!(hash_recovery("ab3cd-ef4gh"), hash_recovery("AB3CD EF4GH"));
        assert_eq!(hash_recovery("ab3cdef4gh").len(), 64);
    }

    #[test]
    fn sign_in_takes_a_code_first_and_ignores_blanks() {
        assert!(matches!(
            login_proof(Some("123456".into()), Some("x".into())),
            Some(Proof::Code(_))
        ));
        assert!(matches!(
            login_proof(Some(" ".into()), Some("ab3cd-ef4gh".into())),
            Some(Proof::Recovery(_))
        ));
        assert!(login_proof(None, Some("".into())).is_none());
        assert!(login_proof(None, None).is_none());
    }

    #[test]
    fn a_key_override_still_opens_secrets_sealed_before_it() {
        let jwt = SecretKey::derive(b"jwt secret");
        let sealed = jwt.seal("JBSWY3DPEHPK3PXP");
        let both = SecretKey::with_fallback(
            SecretKey::derive(b"override"),
            SecretKey::derive(b"jwt secret"),
        );
        assert_eq!(
            both.open_checked(&sealed),
            Some(("JBSWY3DPEHPK3PXP".to_string(), true))
        );
        let fresh = both.seal("JBSWY3DPEHPK3PXP");
        assert_eq!(
            both.open_checked(&fresh),
            Some(("JBSWY3DPEHPK3PXP".to_string(), false))
        );
        // Without an override nothing needs re-sealing.
        assert_eq!(
            jwt.open_checked(&sealed),
            Some(("JBSWY3DPEHPK3PXP".to_string(), false))
        );
        assert_eq!(
            jwt.open_checked("JBSWY3DPEHPK3PXP"),
            Some(("JBSWY3DPEHPK3PXP".to_string(), true))
        );
    }

    #[test]
    fn sso_still_works_with_two_factor_but_google_and_github_dont() {
        assert!(provider_allowed("sso", true));
        assert!(!provider_allowed("google", true));
        assert!(!provider_allowed("github", true));
        assert!(provider_allowed("google", false));
    }

    /// Against a real Redis: `USER_SERVICE_REDIS_URL=… cargo test parallel_guesses`.
    #[tokio::test]
    async fn parallel_guesses_get_at_most_the_limit() {
        let Ok(url) = std::env::var("USER_SERVICE_REDIS_URL") else {
            eprintln!("skipping: USER_SERVICE_REDIS_URL not set");
            return;
        };
        let client = redis::Client::open(url).unwrap();
        let conn = redis::aio::ConnectionManager::new(client).await.unwrap();
        let key = format!("test_attempts:{}", uuid::Uuid::new_v4());
        let tries = (0..40).map(|_| {
            let mut c = conn.clone();
            let k = key.clone();
            tokio::spawn(async move { reserve_attempt(&mut c, &k, 5, 900).await })
        });
        let mut allowed = 0;
        for t in tries {
            if t.await.unwrap() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 5);
        // A success gives its attempt back.
        let mut c = conn.clone();
        release_attempt(&mut c, &key).await;
        assert!(reserve_attempt(&mut c, &key, 5, 900).await);
        assert!(!reserve_attempt(&mut c, &key, 5, 900).await);
        let ttl: i64 = redis::cmd("TTL")
            .arg(&key)
            .query_async(&mut c)
            .await
            .unwrap();
        assert!(ttl > 0 && ttl <= 900);
        let _: () = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut c)
            .await
            .unwrap();
    }

    #[test]
    fn qr_is_an_svg() {
        let svg = qr_svg(&otpauth_url("ana@example.com", "JBSWY3DPEHPK3PXP"));
        assert!(svg.contains("<svg") && svg.contains("</svg>"));
    }

    #[test]
    fn otpauth_url_names_the_account_and_issuer() {
        assert_eq!(
            otpauth_url("ana@example.com", "JBSWY3DPEHPK3PXP"),
            "otpauth://totp/Verdyx:ana%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Verdyx"
        );
    }

    /// Against a real database: `USER_SERVICE_DATABASE_URL=… cargo test two_factor_lifecycle`.
    #[tokio::test]
    async fn two_factor_lifecycle() {
        let Ok(url) = std::env::var("USER_SERVICE_DATABASE_URL") else {
            eprintln!("skipping: USER_SERVICE_DATABASE_URL not set");
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let key = SecretKey::derive(b"test key");
        let user = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'x')",
        )
        .bind(user)
        .bind(format!("u{}", user.simple()))
        .bind(format!("{}@example.test", user.simple()))
        .execute(&pool)
        .await
        .unwrap();
        let stored = || async {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT two_factor_secret FROM users WHERE id = $1",
            )
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        let now = || chrono::Utc::now().timestamp() as u64;

        // A setup started in another tab after the code was checked: the
        // key that was checked is no longer stored, so nothing turns on.
        begin_setup(&pool, &key, user).await.unwrap();
        let checked = stored().await.unwrap();
        let secret = begin_setup(&pool, &key, user).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        assert!(!turn_on(&mut tx, user, &checked, 1).await.unwrap());
        tx.rollback().await.unwrap();
        assert!(stored().await.unwrap().starts_with("v1:"));
        assert!(finish_setup(&pool, &key, user, "000000").await.is_err());
        let codes = finish_setup(&pool, &key, user, &code_at(&secret, now()))
            .await
            .unwrap();
        assert_eq!(codes.len(), 10);
        assert_eq!(status(&pool, user).await.unwrap(), (true, 10));

        // Setting up again is refused and leaves the live secret alone.
        let live = stored().await;
        assert!(matches!(
            begin_setup(&pool, &key, user).await,
            Err(crate::models::UserError::Conflict(_))
        ));
        assert_eq!(stored().await, live);

        // The code used to turn it on can't be used again.
        assert!(
            verify(&pool, &key, user, Proof::Code(code_at(&secret, now())))
                .await
                .is_err()
        );

        // A recovery code works once.
        assert!(matches!(
            verify(&pool, &key, user, Proof::Recovery(codes[0].to_uppercase())).await,
            Ok(Used::Recovery)
        ));
        assert!(verify(&pool, &key, user, Proof::Recovery(codes[0].clone()))
            .await
            .is_err());
        assert_eq!(status(&pool, user).await.unwrap(), (true, 9));

        // New codes, with a recovery code; the old ones stop working.
        let fresh = regenerate(&pool, &key, user, Proof::Recovery(codes[1].clone()))
            .await
            .unwrap();
        assert_eq!(fresh.len(), 10);
        assert!(verify(&pool, &key, user, Proof::Recovery(codes[2].clone()))
            .await
            .is_err());

        // A secret stored before sealing still works, and is sealed after.
        sqlx::query(
            "UPDATE users SET two_factor_secret = $2, two_factor_last_step = NULL WHERE id = $1",
        )
        .bind(user)
        .bind(&secret)
        .execute(&pool)
        .await
        .unwrap();
        assert!(matches!(
            verify(&pool, &key, user, Proof::Code(code_at(&secret, now()))).await,
            Ok(Used::Code)
        ));
        assert!(stored().await.unwrap().starts_with("v1:"));

        // Turning it off needs proof, then clears everything.
        assert!(turn_off(&pool, &key, user, Proof::Code("123456".into()))
            .await
            .is_err());
        turn_off(&pool, &key, user, Proof::Recovery(fresh[0].clone()))
            .await
            .unwrap();
        assert_eq!(status(&pool, user).await.unwrap(), (false, 0));
        assert_eq!(stored().await, None);

        // An admin reset clears it too.
        let secret = begin_setup(&pool, &key, user).await.unwrap();
        finish_setup(&pool, &key, user, &code_at(&secret, now() + 30))
            .await
            .unwrap();
        admin_reset(&pool, user).await.unwrap();
        assert_eq!(status(&pool, user).await.unwrap(), (false, 0));
    }
}
