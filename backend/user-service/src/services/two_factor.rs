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

/// Seals and opens stored secrets.
pub struct SecretKey(LessSafeKey);

impl SecretKey {
    pub fn from_jwt_secret(jwt_secret: &str) -> Self {
        let ikm = std::env::var("TWO_FACTOR_ENCRYPTION_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| jwt_secret.to_string());
        Self::derive(ikm.as_bytes())
    }

    pub fn derive(ikm: &[u8]) -> Self {
        let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"verdyx-two-factor-v1");
        let prk = salt.extract(ikm);
        let okm = prk
            .expand(&[b"two-factor"], &AES_256_GCM)
            .expect("HKDF output length matches AES-256");
        let key: UnboundKey = okm.into();
        Self(LessSafeKey::new(key))
    }

    /// `v1:<base64(nonce || ciphertext || tag)>`
    pub fn seal(&self, plain: &str) -> String {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("system randomness");
        let mut buf = plain.as_bytes().to_vec();
        self.0
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf)
            .expect("AES-GCM seal");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        format!("v1:{}", base64::engine::general_purpose::STANDARD.encode(out))
    }

    /// The plain secret. A value without `v1:` is a secret stored before
    /// sealing existed, returned as it is so it can be re-sealed.
    pub fn open(&self, stored: &str) -> Option<String> {
        let Some(sealed) = stored.strip_prefix("v1:") else {
            return Some(stored.to_string());
        };
        let raw = base64::engine::general_purpose::STANDARD
            .decode(sealed)
            .ok()?;
        if raw.len() < NONCE_LEN {
            return None;
        }
        let (nonce, rest) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut buf = rest.to_vec();
        let plain = self.0.open_in_place(nonce, Aad::empty(), &mut buf).ok()?;
        String::from_utf8(plain.to_vec()).ok()
    }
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
    hex::encode(ring::digest::digest(&ring::digest::SHA256, normalise_recovery(s).as_bytes()))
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
        assert_eq!(key.open("JBSWY3DPEHPK3PXP").as_deref(), Some("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn check_code_accepts_neighbouring_steps_once() {
        let secret = new_secret();
        let now = 1_797_500_000u64;
        let step = (now / STEP_SECS) as i64;
        assert_eq!(check_code(&secret, &code_at(&secret, now), now, None), Some(step));
        // The same code again is refused.
        assert_eq!(check_code(&secret, &code_at(&secret, now), now, Some(step)), None);
        // The previous step still works if it wasn't used.
        assert_eq!(
            check_code(&secret, &code_at(&secret, now - 30), now, Some(step - 2)),
            Some(step - 1)
        );
        // Two steps away is too far.
        assert_eq!(check_code(&secret, &code_at(&secret, now - 60), now, None), None);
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
    fn otpauth_url_names_the_account_and_issuer() {
        assert_eq!(
            otpauth_url("ana@example.com", "JBSWY3DPEHPK3PXP"),
            "otpauth://totp/Verdyx:ana%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Verdyx"
        );
    }
}
