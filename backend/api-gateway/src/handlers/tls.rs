//! The TLS certificate a host actually serves. See `docs/design/coverage.md`.
//!
//! Certificate transparency logs say what was issued; this says what a
//! browser is shown. It opens a TLS connection to port 443 through the
//! public-only resolver, completes the handshake and closes it, so nothing
//! is requested from the site. Then it reads the leaf certificate:
//!
//! - **Expired**, **not valid yet** or **expiring** within [`EXPIRING_DAYS`],
//!   from the certificate's own dates.
//! - **Wrong name**: none of its names cover the host.
//! - **Untrusted**: it doesn't chain to a root browsers trust. The chain is
//!   checked as of a moment inside the certificate's validity, so an expired
//!   certificate is reported as expired and not also as untrusted.
//!
//! Like the other checks, a connection that fails is "couldn't check", never
//! "fine".

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::{json, Value};

use super::exposure::{issues_json, Issue};
use super::web_recon::{name_covers, Recheck};
use crate::services::webhook_delivery::{check_url, is_public};

/// A certificate this close to expiry is reported.
pub const EXPIRING_DAYS: i64 = 14;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Names shown in a report.
const MAX_NAMES: usize = 20;

// ─── Reading a certificate ────────────────────────────────────────────────

/// What a report needs from a leaf certificate.
#[derive(Clone, Debug, PartialEq)]
pub struct CertInfo {
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// The issuer's organization ("Google Trust Services"), where the
    /// issuer's name ("WE1") is an intermediate's.
    pub issuer_org: Option<String>,
    /// DNS names from the subject alternative name extension. Browsers
    /// ignore the subject's common name, so only these count.
    pub names: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    /// Issuer and subject are the same: usually a self-signed certificate.
    pub self_issued: bool,
}

/// One DER element: its tag, its content and what follows it.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The element with `tag` at the start of `input`, and what follows.
fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (t, content, rest) = tlv(input)?;
    (t == tag).then_some((content, rest))
}

const SEQUENCE: u8 = 0x30;
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

fn parse_time(tag: u8, content: &[u8]) -> Option<DateTime<Utc>> {
    let s = std::str::from_utf8(content).ok()?;
    let s = s.strip_suffix('Z')?;
    let full = match tag {
        // UTCTime: two-digit years, 1950 to 2049.
        0x17 => {
            let yy: u32 = s.get(..2)?.parse().ok()?;
            format!("{}{s}", if yy < 50 { "20" } else { "19" })
        }
        0x18 => s.to_string(),
        _ => return None,
    };
    NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%S")
        .ok()
        .map(|t| t.and_utc())
}

/// The value of the attribute `oid` in a distinguished name.
fn name_attribute(name: &[u8], oid: &[u8]) -> Option<String> {
    let mut sets = name;
    while let Some((set, rest)) = expect(sets, 0x31) {
        sets = rest;
        let mut attrs = set;
        while let Some((attr, more)) = expect(attrs, SEQUENCE) {
            attrs = more;
            let Some((id, value)) = expect(attr, 0x06) else {
                continue;
            };
            if id == oid {
                let (_, text, _) = tlv(value)?;
                return Some(String::from_utf8_lossy(text).into_owned());
            }
        }
    }
    None
}

/// The DNS names in a subject alternative name extension's value.
fn alt_names(value: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some((mut names, _)) = expect(value, SEQUENCE) else {
        return out;
    };
    while let Some((tag, content, rest)) = tlv(names) {
        names = rest;
        // [2] IMPLICIT IA5String: dNSName.
        if tag == 0x82 {
            out.push(String::from_utf8_lossy(content).to_ascii_lowercase());
        }
    }
    out
}

/// Reads the parts of an X.509 certificate a report shows. `None` when it
/// can't be read.
pub fn parse_certificate(der: &[u8]) -> Option<CertInfo> {
    let (cert, _) = expect(der, SEQUENCE)?;
    let (tbs, _) = expect(cert, SEQUENCE)?;
    let mut rest = tbs;
    // [0] version, optional.
    if let Some((0xa0, _, more)) = tlv(rest) {
        rest = more;
    }
    let (_, rest) = expect(rest, 0x02)?; // serial
    let (_, rest) = expect(rest, SEQUENCE)?; // signature algorithm
    let (issuer, rest) = expect(rest, SEQUENCE)?;
    let (validity, rest) = expect(rest, SEQUENCE)?;
    let (subject, rest) = expect(rest, SEQUENCE)?;
    let (_, mut rest) = expect(rest, SEQUENCE)?; // public key

    let (t1, before, more) = tlv(validity)?;
    let (t2, after, _) = tlv(more)?;
    let not_before = parse_time(t1, before)?;
    let not_after = parse_time(t2, after)?;

    let mut names = Vec::new();
    while let Some((tag, content, more)) = tlv(rest) {
        rest = more;
        if tag != 0xa3 {
            continue; // [1] and [2] unique ids
        }
        let Some((mut exts, _)) = expect(content, SEQUENCE) else {
            break;
        };
        while let Some((ext, more)) = expect(exts, SEQUENCE) {
            exts = more;
            let Some((oid, mut body)) = expect(ext, 0x06) else {
                continue;
            };
            if let Some((0x01, _, after_critical)) = tlv(body) {
                body = after_critical;
            }
            if oid == OID_SUBJECT_ALT_NAME {
                if let Some((value, _)) = expect(body, 0x04) {
                    names = alt_names(value);
                }
            }
        }
    }

    let label = |name: &[u8]| {
        name_attribute(name, OID_COMMON_NAME).or_else(|| name_attribute(name, OID_ORGANIZATION))
    };
    Some(CertInfo {
        subject: label(subject),
        issuer: label(issuer),
        issuer_org: name_attribute(issuer, OID_ORGANIZATION),
        names,
        not_before,
        not_after,
        self_issued: issuer == subject,
    })
}

// ─── What counts as an issue ──────────────────────────────────────────────

fn day(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d").to_string()
}

/// The issues with `host`'s certificate. `untrusted` is why the chain
/// isn't trusted, if it isn't.
pub fn tls_issues(
    host: &str,
    cert: &CertInfo,
    untrusted: Option<&str>,
    now: DateTime<Utc>,
) -> Vec<Issue> {
    let mut out = Vec::new();
    if now >= cert.not_after {
        out.push(Issue {
            id: "cert-expired".into(),
            severity: "high",
            title: format!("The TLS certificate for {host} has expired"),
            detail: format!(
                "It expired on {}. Browsers show a full-page warning instead of the site.",
                day(cert.not_after)
            ),
        });
    } else if now < cert.not_before {
        out.push(Issue {
            id: "cert-not-yet-valid".into(),
            severity: "medium",
            title: format!("The TLS certificate for {host} isn't valid yet"),
            detail: format!(
                "It's valid from {}. Until then browsers reject it; the server's clock or \
                 the certificate may be wrong.",
                day(cert.not_before)
            ),
        });
    } else if cert.not_after - now <= chrono::Duration::days(EXPIRING_DAYS) {
        let days = (cert.not_after - now).num_days();
        out.push(Issue {
            id: "cert-expiring".into(),
            severity: "medium",
            title: format!("The TLS certificate for {host} expires soon"),
            detail: format!(
                "It expires on {} ({}). If it isn't renewed, browsers will block the site.",
                day(cert.not_after),
                match days {
                    0 => "today".to_string(),
                    1 => "in 1 day".to_string(),
                    n => format!("in {n} days"),
                }
            ),
        });
    }
    if !cert.names.iter().any(|n| name_covers(n, host)) {
        let shown: Vec<&str> = cert.names.iter().take(10).map(String::as_str).collect();
        out.push(Issue {
            id: "cert-wrong-name".into(),
            severity: "high",
            title: format!("The TLS certificate for {host} is for a different name"),
            detail: if shown.is_empty() {
                "It lists no DNS names, so browsers reject it for any host.".to_string()
            } else {
                format!(
                    "It covers {}, not {host}. Browsers reject it.",
                    shown.join(", ")
                )
            },
        });
    }
    if let Some(reason) = untrusted {
        out.push(Issue {
            id: "cert-untrusted".into(),
            severity: "high",
            title: format!("The TLS certificate for {host} isn't trusted"),
            detail: format!("Browsers don't trust it: {reason}."),
        });
    }
    out
}

/// Why a chain isn't trusted, in words, or `None` if it is. A wrong name is
/// checked separately, from the certificate's names.
pub fn untrusted_reason(result: &Result<(), rustls::Error>, self_issued: bool) -> Option<String> {
    let e = match result {
        Ok(()) => return None,
        Err(rustls::Error::InvalidCertificate(e)) => e,
        Err(other) => return Some(format!("the certificate couldn't be checked ({other})")),
    };
    Some(match e {
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            return None
        }
        CertificateError::UnknownIssuer if self_issued => {
            "it's self-signed, not issued by a certificate authority".to_string()
        }
        CertificateError::UnknownIssuer => "it isn't issued by a certificate authority browsers \
            trust, or the server leaves out an intermediate certificate"
            .to_string(),
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            "a certificate in its chain has expired".to_string()
        }
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            "a certificate in its chain isn't valid yet".to_string()
        }
        CertificateError::Revoked => "it has been revoked".to_string(),
        CertificateError::BadSignature => "its signature doesn't verify".to_string(),
        other => format!("{other:?}"),
    })
}

// ─── The handshake ────────────────────────────────────────────────────────

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

static WEBPKI: LazyLock<Arc<WebPkiServerVerifier>> = LazyLock::new(|| {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .expect("TLS verifier")
});

#[derive(Debug)]
struct Seen {
    leaf: Vec<u8>,
    trust: Result<(), rustls::Error>,
}

/// Records the certificate and whether it's trusted, then lets the handshake
/// finish whatever the answer, so the issues can be reported. Nothing is
/// sent over the connection, so finishing it trusts nothing.
#[derive(Debug, Default)]
struct Recording {
    seen: Mutex<Option<Seen>>,
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The chain is checked at a moment the leaf is valid, so trust is
        // judged apart from the leaf's own dates.
        let at = match parse_certificate(end_entity.as_ref()) {
            Some(c) => {
                let lo = c.not_before.timestamp().max(0) as u64;
                let hi = (c.not_after.timestamp().max(1) - 1) as u64;
                UnixTime::since_unix_epoch(Duration::from_secs(now.as_secs().clamp(lo, hi.max(lo))))
            }
            None => now,
        };
        let trust = WEBPKI
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, at)
            .map(|_| ());
        *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(Seen {
            leaf: end_entity.as_ref().to_vec(),
            trust,
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        WEBPKI.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        WEBPKI.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        WEBPKI.supported_verify_schemes()
    }
}

/// A public address for `host` on port 443.
pub(crate) async fn public_address(host: &str) -> Result<SocketAddr, String> {
    check_url(&format!("https://{host}/")).map_err(str::to_string)?;
    let found = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, 443)))
        .await
        .map_err(|_| "looking up the host timed out".to_string())?
        .map_err(|e| format!("the host couldn't be looked up: {e}"))?;
    found
        .into_iter()
        .find(|a| is_public(a.ip()))
        .ok_or_else(|| format!("{host} doesn't resolve to a public address"))
}

/// Connects to `host`:443 and returns the leaf certificate, whether it's
/// trusted and the TLS version agreed.
async fn handshake(host: &str) -> Result<(Seen, Option<String>), String> {
    let addr = public_address(host).await?;
    let name = ServerName::try_from(host.to_string()).map_err(|_| "not a valid host name")?;
    let recording = Arc::new(Recording::default());
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(recording.clone())
        .with_no_client_auth();
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connecting to {host}:443 timed out"))?
        .map_err(|e| format!("couldn't connect to {host}:443: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, tcp)).await;
    let seen = recording
        .seen
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    match (result, seen) {
        (Ok(Ok(stream)), Some(seen)) => {
            let version = stream
                .get_ref()
                .1
                .protocol_version()
                .map(|v| format!("{v:?}").replace("TLSv1_", "TLS 1."));
            Ok((seen, version))
        }
        (Ok(Err(e)), _) => Err(format!("the TLS handshake with {host} failed: {e}")),
        (Err(_), _) => Err(format!("the TLS handshake with {host} timed out")),
        (Ok(Ok(_)), None) => Err(format!("{host} didn't present a certificate")),
    }
}

/// The `tls` section of a report.
pub async fn tls_section(host: &str) -> Value {
    let (seen, version) = match handshake(host).await {
        Ok(found) => found,
        Err(e) => return json!({ "available": false, "error": e }),
    };
    let Some(cert) = parse_certificate(&seen.leaf) else {
        return json!({ "available": false, "error": "The certificate couldn't be read." });
    };
    let reason = untrusted_reason(&seen.trust, cert.self_issued);
    let issues = tls_issues(host, &cert, reason.as_deref(), Utc::now());
    json!({
        "available": true,
        "host": host,
        "protocol": version,
        "certificate": {
            "subject": cert.subject,
            "issuer": cert.issuer,
            "issuerOrganization": cert.issuer_org,
            "names": cert.names.iter().take(MAX_NAMES).collect::<Vec<_>>(),
            "notBefore": cert.not_before.to_rfc3339(),
            "notAfter": cert.not_after.to_rfc3339(),
            "selfSigned": cert.self_issued,
        },
        "issues": issues_json(&issues),
    })
}

pub async fn recheck_tls(host: &str, issue: &str) -> Recheck {
    super::exposure::recheck_from(&tls_section(host).await, issue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use chrono::TimeZone;

    /// Self-signed, CN=example.com, O=Example Ltd, names example.com and
    /// *.example.com, valid 2026-12-02 11:03:35 to 2027-01-01 11:03:35 UTC.
    const FIXTURE: &str = "MIICazCCAhKgAwIBAgIJAO0zsr070mfFMAoGCCqGSM49BAMCMCwxFDASBgNVBAMMC2V4YW1wbGUuY29tMRQwEgYDVQQKDAtFeGFtcGxlIEx0ZDAeFw0yNjEyMDIxMTAzMzVaFw0yNzAxMDExMTAzMzVaMCwxFDASBgNVBAMMC2V4YW1wbGUuY29tMRQwEgYDVQQKDAtFeGFtcGxlIEx0ZDCCAUswggEDBgcqhkjOPQIBMIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAAAAAAAAAAAAAAAP///////////////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP///////////////AQgWsY12Ko6k+ez671VdpiGvGUdBrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////AAAAAP//////////vOb6racXnoTzucrC/GMlUQIBAQNCAAT2ye77B/SY6ELV/LmEAdL9viJDXqONBSjQBhzgFIHdv5qWMJDhXf1N82CXtrNBfbiatW0uCTRm4Hj2bvFSIyfAoykwJzAlBgNVHREEHjAcggtleGFtcGxlLmNvbYINKi5leGFtcGxlLmNvbTAKBggqhkjOPQQDAgNHADBEAiBEAIRwMV0h4mqcJ3PvfluN4/lfjEmeGQD98+IGboOVXgIgYqY6TlonFfkYfCSZ/yqpMO0vy5vhdJYNbBSB/lzFToA=";

    fn fixture() -> CertInfo {
        let der = base64::engine::general_purpose::STANDARD
            .decode(FIXTURE)
            .unwrap();
        parse_certificate(&der).unwrap()
    }

    fn at(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, 12, 0, 0).unwrap()
    }

    fn ids(v: &[Issue]) -> Vec<&str> {
        v.iter().map(|i| i.id.as_str()).collect()
    }

    #[test]
    fn reads_a_certificate() {
        let c = fixture();
        assert_eq!(c.subject.as_deref(), Some("example.com"));
        assert_eq!(c.issuer.as_deref(), Some("example.com"));
        assert_eq!(c.names, vec!["example.com", "*.example.com"]);
        assert_eq!(
            c.not_before,
            Utc.with_ymd_and_hms(2026, 12, 2, 11, 3, 35).unwrap()
        );
        assert_eq!(
            c.not_after,
            Utc.with_ymd_and_hms(2027, 1, 1, 11, 3, 35).unwrap()
        );
        assert!(c.self_issued);
    }

    #[test]
    fn garbage_is_not_a_certificate() {
        assert!(parse_certificate(b"").is_none());
        assert!(parse_certificate(b"\x30\x84\xff\xff\xff\xff").is_none());
        assert!(parse_certificate(b"<html>not a cert</html>").is_none());
        let der = base64::engine::general_purpose::STANDARD
            .decode(FIXTURE)
            .unwrap();
        for cut in [1, 10, 100, der.len() - 1] {
            assert!(parse_certificate(&der[..cut]).is_none(), "cut at {cut}");
        }
    }

    #[test]
    fn dates_decide_expired_expiring_and_not_yet_valid() {
        let c = fixture();
        assert!(tls_issues("example.com", &c, None, at(2026, 12, 3)).is_empty());
        let soon = tls_issues("example.com", &c, None, at(2026, 12, 25));
        assert_eq!(ids(&soon), vec!["cert-expiring"]);
        assert_eq!(soon[0].severity, "medium");
        assert!(soon[0].detail.contains("2027-01-01 (in 6 days)"));
        let gone = tls_issues("example.com", &c, None, at(2027, 2, 1));
        assert_eq!(ids(&gone), vec!["cert-expired"]);
        assert_eq!(gone[0].severity, "high");
        assert_eq!(
            ids(&tls_issues("example.com", &c, None, at(2026, 11, 1))),
            vec!["cert-not-yet-valid"]
        );
    }

    #[test]
    fn names_must_cover_the_host() {
        let c = fixture();
        let now = at(2026, 12, 3);
        assert!(tls_issues("www.example.com", &c, None, now).is_empty());
        let wrong = tls_issues("a.b.example.com", &c, None, now);
        assert_eq!(ids(&wrong), vec!["cert-wrong-name"]);
        assert!(wrong[0].detail.contains("example.com, *.example.com"));
        let none = CertInfo { names: vec![], ..c };
        assert!(tls_issues("example.com", &none, None, now)[0]
            .detail
            .contains("no DNS names"));
    }

    #[test]
    fn trust_is_reported_apart_from_names() {
        let unknown = Err(rustls::Error::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ));
        assert!(untrusted_reason(&Ok(()), false).is_none());
        assert!(untrusted_reason(&unknown, true)
            .unwrap()
            .contains("self-signed"));
        assert!(untrusted_reason(&unknown, false)
            .unwrap()
            .contains("intermediate"));
        let name = Err(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName,
        ));
        assert!(untrusted_reason(&name, false).is_none());
        let c = fixture();
        let issues = tls_issues("example.com", &c, Some("it's self-signed"), at(2026, 12, 3));
        assert_eq!(ids(&issues), vec!["cert-untrusted"]);
        assert_eq!(
            issues[0].detail,
            "Browsers don't trust it: it's self-signed."
        );
    }

    /// Hits the network: `cargo test -- --ignored live_tls_check`.
    #[tokio::test]
    #[ignore]
    async fn live_tls_check() {
        for (host, expected) in [
            ("example.com", None),
            ("expired.badssl.com", Some("cert-expired")),
            ("wrong.host.badssl.com", Some("cert-wrong-name")),
            ("self-signed.badssl.com", Some("cert-untrusted")),
            ("untrusted-root.badssl.com", Some("cert-untrusted")),
        ] {
            // badssl.com is slow and sometimes drops connections.
            let mut s = tls_section(host).await;
            for _ in 0..2 {
                if s["available"] == true {
                    break;
                }
                s = tls_section(host).await;
            }
            println!("{host}: {s}");
            assert_eq!(s["available"], true, "{host}");
            let found: Vec<&str> = s["issues"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|i| i["id"].as_str())
                .collect();
            match expected {
                None => assert!(found.is_empty(), "{host}: {found:?}"),
                Some(id) => assert!(found.contains(&id), "{host}: {found:?}"),
            }
        }
    }
}
