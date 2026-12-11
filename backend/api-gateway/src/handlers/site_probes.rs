//! Light probes for the website checks, beyond the one page load.
//!
//! Each one is something any visitor or browser does, and none sends an
//! attack payload:
//!
//! - **Old TLS versions:** one TLS 1.0 and one TLS 1.1 ClientHello, read until
//!   the server's first reply (a ServerHello means accepted, an alert or a
//!   closed connection means refused), then closed. No session is set up.
//! - **CORS:** the page requested twice with an `Origin` header, a made-up
//!   site and `null`, reading only the response headers.
//! - **Source maps:** `<script>.map` for up to three of the site's own
//!   scripts, the file browsers' developer tools request.
//! - **Email extras:** DNS lookups for DKIM (common selectors), MTA-STS,
//!   TLS-RPT and BIMI.
//!
//! Every connection goes to a public address only, like the rest of the
//! site checks.

use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const READ_TIMEOUT: Duration = Duration::from_secs(6);

// ─────────────────────────── Old TLS versions ───────────────────────────

/// A minimal ClientHello offering only `version` (0x0301 = TLS 1.0,
/// 0x0302 = TLS 1.1), with the cipher suites servers of that era accept.
pub fn legacy_client_hello(host: &str, version: u16) -> Vec<u8> {
    let mut random = [0u8; 32];
    for (i, b) in uuid::Uuid::new_v4()
        .as_bytes()
        .iter()
        .chain(uuid::Uuid::new_v4().as_bytes())
        .enumerate()
    {
        random[i] = *b;
    }
    let suites: [u16; 9] = [
        0xc013, // ECDHE-RSA-AES128-SHA
        0xc014, // ECDHE-RSA-AES256-SHA
        0xc009, // ECDHE-ECDSA-AES128-SHA
        0xc00a, // ECDHE-ECDSA-AES256-SHA
        0x002f, // AES128-SHA
        0x0035, // AES256-SHA
        0x0033, // DHE-RSA-AES128-SHA
        0x000a, // DES-CBC3-SHA
        0x00ff, // renegotiation info SCSV
    ];

    let mut ext = Vec::new();
    // server_name
    let name = host.as_bytes();
    let mut sni = Vec::new();
    sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni.push(0); // host_name
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);
    // supported_groups: x25519, secp256r1, secp384r1
    ext.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
    ]);
    // ec_point_formats: uncompressed
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    let mut body = Vec::new();
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(0); // no session id
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression: null
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Whether the server's first reply accepts `version`: a ServerHello that
/// agrees to it. An alert, another version or anything else is a refusal.
pub fn accepts_version(reply: &[u8], version: u16) -> bool {
    // Record: type(1) version(2) length(2), then handshake: type(1) length(3)
    // server_version(2).
    reply.len() >= 11
        && reply[0] == 0x16
        && reply[5] == 0x02
        && u16::from_be_bytes([reply[9], reply[10]]) == version
}

async fn offer(host: &str, addr: std::net::SocketAddr, version: u16) -> Result<bool, String> {
    let mut tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| "connecting timed out".to_string())?
        .map_err(|e| format!("couldn't connect: {e}"))?;
    tcp.write_all(&legacy_client_hello(host, version))
        .await
        .map_err(|e| format!("couldn't send: {e}"))?;
    let mut reply = vec![0u8; 64];
    let read = tokio::time::timeout(READ_TIMEOUT, tcp.read(&mut reply)).await;
    // A reset or a closed connection is how many servers refuse.
    let n = match read {
        Ok(Ok(n)) => n,
        Ok(Err(_)) => 0,
        Err(_) => return Err("the server didn't answer".to_string()),
    };
    Ok(accepts_version(&reply[..n], version))
}

/// The `legacyTls` section: which of TLS 1.0 and 1.1 the server still accepts.
pub async fn legacy_tls(host: &str) -> Value {
    let addr = match super::tls::public_address(host).await {
        Ok(a) => a,
        Err(e) => return json!({ "available": false, "error": e }),
    };
    let (v10, v11) = tokio::join!(offer(host, addr, 0x0301), offer(host, addr, 0x0302));
    match (v10, v11) {
        (Ok(a), Ok(b)) => {
            let accepted: Vec<&str> = [(a, "TLS 1.0"), (b, "TLS 1.1")]
                .into_iter()
                .filter_map(|(ok, name)| ok.then_some(name))
                .collect();
            json!({ "available": true, "accepted": accepted })
        }
        (Err(e), _) | (_, Err(e)) => json!({ "available": false, "error": e }),
    }
}

// ─────────────────────────── CORS ───────────────────────────

/// An origin no one owns, so a reflection of it can only be reflection.
pub const CORS_PROBE_ORIGIN: &str = "https://cors-check.verdyx.invalid";

/// What a response's CORS headers allow `origin` to do.
pub fn cors_verdict(acao: Option<&str>, acac: Option<&str>, origin: &str) -> &'static str {
    let credentials = acac.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    match acao.map(str::trim) {
        Some(v) if v == origin && credentials => "reflects-with-credentials",
        Some(v) if v == origin => "reflects",
        Some("*") => "wildcard",
        _ => "denied",
    }
}

/// The `cors` section: whether the page trusts any site, or `null`, to read
/// it with the visitor's cookies.
pub async fn cors(client: &reqwest::Client, url: &str) -> Value {
    let ask = |origin: &'static str| {
        let client = client.clone();
        let url = url.to_string();
        async move {
            let resp = client
                .get(&url)
                .header("Origin", origin)
                .send()
                .await
                .ok()?;
            let h = resp.headers();
            let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
            Some(cors_verdict(
                get("access-control-allow-origin").as_deref(),
                get("access-control-allow-credentials").as_deref(),
                origin,
            ))
        }
    };
    let (made_up, null) = tokio::join!(ask(CORS_PROBE_ORIGIN), ask("null"));
    match (made_up, null) {
        (Some(a), Some(b)) => json!({ "available": true, "anyOrigin": a, "nullOrigin": b }),
        _ => {
            json!({ "available": false, "error": "The page couldn't be requested with an Origin header." })
        }
    }
}

// ─────────────────────────── Source maps ───────────────────────────

const MAP_BYTES: usize = 256 * 1024;

/// A source map, rather than a "not found" page served with 200.
pub fn looks_like_source_map(body: &str) -> bool {
    let head = body.trim_start();
    head.starts_with('{') && head.contains("\"mappings\"") && head.contains("\"sources\"")
}

/// The `sourceMaps` section: which of the site's own scripts publish a map.
pub async fn source_maps(client: &reqwest::Client, scripts: &[String]) -> Value {
    let checks = scripts.iter().take(3).map(|s| {
        let client = client.clone();
        let map = format!("{}.map", s.split(['?', '#']).next().unwrap_or(s));
        async move {
            let mut resp = client.get(&map).send().await.ok()?;
            if !resp.status().is_success() {
                return Some((map, false));
            }
            let mut body = Vec::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                body.extend_from_slice(&chunk);
                if body.len() >= MAP_BYTES {
                    break;
                }
            }
            Some((map, looks_like_source_map(&String::from_utf8_lossy(&body))))
        }
    });
    let results: Vec<Option<(String, bool)>> = futures_util::future::join_all(checks).await;
    let checked = results.iter().flatten().count();
    let exposed: Vec<String> = results
        .into_iter()
        .flatten()
        .filter(|(_, found)| *found)
        .map(|(url, _)| url)
        .collect();
    json!({ "checked": checked, "exposed": exposed })
}

// ─────────────────────────── Email extras ───────────────────────────

/// DKIM selectors the big mail services and common setups use. DKIM keys
/// can only be found by name, so "none found" means none of these.
const DKIM_SELECTORS: &[&str] = &[
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "k2",
    "s1",
    "s2",
    "dkim",
    "mail",
    "smtp",
    "mxvault",
    "protonmail",
    "zoho",
    "fm1",
    "everlytickey1",
    "mandrill",
    "sendgrid",
    // Brevo, Cloudflare Email Routing, Resend, Postmark, Mailjet, Mailchimp,
    // Mailgun and iCloud Mail.
    "brevo1",
    "brevo2",
    "cf2024-1",
    "resend",
    "pm",
    "mailjet",
    "k3",
    "mx",
    "sig1",
];

/// The `emailExtras` section for a domain that receives mail.
pub async fn email_extras(root: &str) -> Value {
    use super::web_recon::lookup_txt;
    let dkim = futures_util::future::join_all(DKIM_SELECTORS.iter().map(|sel| async move {
        let found = lookup_txt(&format!("{sel}._domainkey.{root}"))
            .await
            .map(|txt| {
                txt.iter()
                    .any(|t| t.contains("p=") || t.to_ascii_lowercase().contains("v=dkim1"))
            });
        (*sel, found)
    }));
    let (mta_name, rpt_name, bimi_name) = (
        format!("_mta-sts.{root}"),
        format!("_smtp._tls.{root}"),
        format!("default._bimi.{root}"),
    );
    let (dkim, mta_sts, tls_rpt, bimi) = tokio::join!(
        dkim,
        lookup_txt(&mta_name),
        lookup_txt(&rpt_name),
        lookup_txt(&bimi_name),
    );
    fn has(r: &Result<Vec<String>, String>, prefix: &str) -> Result<bool, ()> {
        r.as_ref()
            .map(|txt| {
                txt.iter()
                    .any(|t| t.trim().to_ascii_lowercase().starts_with(prefix))
            })
            .map_err(|_| ())
    }
    let dkim_failed = dkim.iter().all(|(_, r)| r.is_err());
    let selectors: Vec<&str> = dkim
        .iter()
        .filter(|(_, r)| matches!(r, Ok(true)))
        .map(|(s, _)| *s)
        .collect();
    match (
        has(&mta_sts, "v=stsv1"),
        has(&tls_rpt, "v=tlsrptv1"),
        has(&bimi, "v=bimi1"),
    ) {
        (Ok(mta), Ok(rpt), Ok(b)) if !dkim_failed => json!({
            "available": true,
            "dkimSelectors": selectors,
            "mtaSts": mta,
            "tlsRpt": rpt,
            "bimi": b,
        }),
        _ => {
            json!({ "available": false, "error": "The DNS lookups for DKIM, MTA-STS and BIMI failed." })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_is_well_formed() {
        let hello = legacy_client_hello("example.com", 0x0302);
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(record_len, hello.len() - 5);
        assert_eq!(hello[5], 0x01, "ClientHello");
        let hs_len = u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize;
        assert_eq!(hs_len, hello.len() - 9);
        assert_eq!(&hello[9..11], &[0x03, 0x02], "offers TLS 1.1");
        assert!(hello.windows(11).any(|w| w == b"example.com"));
    }

    #[test]
    fn only_a_server_hello_for_the_offered_version_counts() {
        // ServerHello for TLS 1.1.
        let hello11 = [
            0x16, 0x03, 0x02, 0x00, 0x4a, 0x02, 0x00, 0x00, 0x46, 0x03, 0x02,
        ];
        assert!(accepts_version(&hello11, 0x0302));
        assert!(!accepts_version(&hello11, 0x0301));
        // A protocol_version alert.
        assert!(!accepts_version(
            &[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46],
            0x0301
        ));
        // Nothing, or a closed connection.
        assert!(!accepts_version(&[], 0x0301));
    }

    #[test]
    fn cors_verdicts() {
        let o = CORS_PROBE_ORIGIN;
        assert_eq!(
            cors_verdict(Some(o), Some("true"), o),
            "reflects-with-credentials"
        );
        assert_eq!(cors_verdict(Some(o), None, o), "reflects");
        assert_eq!(cors_verdict(Some("*"), Some("true"), o), "wildcard");
        assert_eq!(
            cors_verdict(Some("https://verdyx.dev"), Some("true"), o),
            "denied"
        );
        assert_eq!(cors_verdict(None, None, o), "denied");
        assert_eq!(
            cors_verdict(Some("null"), Some("true"), "null"),
            "reflects-with-credentials"
        );
    }

    #[test]
    fn source_maps_are_recognised_not_soft_404s() {
        assert!(looks_like_source_map(
            r#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#
        ));
        assert!(!looks_like_source_map(
            "<!doctype html><title>Not found</title>"
        ));
        assert!(!looks_like_source_map(r#"{"error":"not found"}"#));
    }

    /// Needs network: `LEGACY_TLS_HOST=example.com cargo test -p api-gateway --bin api-gateway legacy_tls_live -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn legacy_tls_live() {
        let host = std::env::var("LEGACY_TLS_HOST").unwrap_or_default();
        println!("LEGACY {host}: {}", legacy_tls(&host).await);
    }
}
