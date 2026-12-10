//! Comprehensive Website Intelligence & OSINT Reconnaissance Handler.
//!
//! Performs live HTTP, TLS, DNS-over-HTTPS, Shodan InternetDB, RDAP/WHOIS,
//! Certificate Transparency (`crt.sh`), Wayback Machine, HIBP domain breaches,
//! `robots.txt`, `sitemap.xml`, `security.txt`, and HTML DOM/security auditing
//! across 36+ modules.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use uuid::Uuid;

use super::web_recon::{
    certificate_for_host, enumerate_subdomains, name_covers, registrable_domain,
};
use crate::services::webhook_delivery::{
    check_url, is_public, public_client_builder, safe_redirects,
};
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct WebIntelQuery {
    pub url: String,
}

const USER_AGENT: &str = "Mozilla/5.0 (compatible; Verdyx-Recon/3.0; +https://verdyx.dev)";

/// The URL to inspect, its host and origin. Private, reserved and internal
/// targets are refused here; names are checked again when connecting, since
/// they can resolve anywhere.
pub(crate) fn normalize_target_url(
    raw: &str,
) -> Result<(reqwest::Url, String, String), StatusCode> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    check_url(&with_scheme).map_err(|_| StatusCode::BAD_REQUEST)?;
    let parsed = reqwest::Url::parse(&with_scheme).map_err(|_| StatusCode::BAD_REQUEST)?;
    let host = parsed
        .host_str()
        .ok_or(StatusCode::BAD_REQUEST)?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase();
    let origin = format!(
        "{}://{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or(&host)
    );
    Ok((parsed, host, origin))
}

/// A client for the target: public addresses only, redirects checked.
fn target_client(timeout: Duration, follow_redirects: bool) -> Result<reqwest::Client, StatusCode> {
    public_client_builder(false)
        .redirect(if follow_redirects {
            safe_redirects(5)
        } else {
            reqwest::redirect::Policy::none()
        })
        .user_agent(USER_AGENT)
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// `GET /api/v1/submissions/:submission_id/web-intel`
pub async fn get_submission_web_intel(
    State(state): State<AppState>,
    claims: Option<crate::middleware::auth::Claims>,
    Path(submission_id): Path<Uuid>,
) -> Result<Json<Value>, StatusCode> {
    let sub = crate::handlers::submission::load_visible_submission(
        &state,
        submission_id,
        claims.as_ref(),
    )
    .await?;

    let target_raw = sub
        .url
        .or(sub.original_filename)
        .ok_or(StatusCode::BAD_REQUEST)?;

    // Only run web intelligence if the target looks like a URL or domain
    if !target_raw.contains('.') && !target_raw.starts_with("http") {
        return Err(StatusCode::BAD_REQUEST);
    }

    let report = run_full_web_intel(&target_raw).await?;
    Ok(Json(report))
}

/// `GET /api/v1/analysis/web-intel?url=...`
pub async fn inspect_url_web_intel(
    _claims: Option<crate::middleware::auth::Claims>,
    Query(query): Query<WebIntelQuery>,
) -> Result<Json<Value>, StatusCode> {
    let report = run_full_web_intel(&query.url).await?;
    Ok(Json(report))
}

async fn doh_query(client: &reqwest::Client, name: String, record_type: &'static str) -> Value {
    let url = format!(
        "https://cloudflare-dns.com/dns-query?name={}&type={}",
        urlencoding::encode(&name),
        record_type
    );
    match client
        .get(&url)
        .header("Accept", "application/dns-json")
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        Ok(resp) => resp.json::<Value>().await.unwrap_or_else(|_| json!({})),
        Err(_) => json!({}),
    }
}

fn extract_doh_answers(doh: &Value) -> Vec<Value> {
    doh.get("Answer")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .map(|item| {
                    json!({
                        "name": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                        "type": item.get("type").and_then(|v| v.as_u64()).unwrap_or(0),
                        "ttl": item.get("TTL").and_then(|v| v.as_u64()).unwrap_or(0),
                        "data": item.get("data").and_then(|v| v.as_str()).unwrap_or("").trim_matches('"'),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

pub async fn run_full_web_intel(raw_url: &str) -> Result<Value, StatusCode> {
    let started = Instant::now();
    let (parsed_url, host, origin) = normalize_target_url(raw_url)?;
    let root_domain = registrable_domain(&host);
    let full_url_str = parsed_url.to_string();

    let client = target_client(Duration::from_secs(7), true)?;
    let no_redirect_client = target_client(Duration::from_secs(4), false)?;

    // 1. Resolve IP addresses (IPv4 & IPv6). A name that only resolves to
    // private addresses is refused, the same as a private IP.
    let port = parsed_url.port_or_known_default().unwrap_or(443);
    let all_addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map(|iter| iter.collect())
        .unwrap_or_default();
    let resolved_addrs: Vec<std::net::SocketAddr> = all_addrs
        .iter()
        .copied()
        .filter(|a| is_public(a.ip()))
        .collect();
    if !all_addrs.is_empty() && resolved_addrs.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut ipv4_list = Vec::new();
    let mut ipv6_list = Vec::new();
    for addr in &resolved_addrs {
        match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                let s = v4.to_string();
                if !ipv4_list.contains(&s) {
                    ipv4_list.push(s);
                }
            }
            std::net::IpAddr::V6(v6) => {
                let s = v6.to_string();
                if !ipv6_list.contains(&s) {
                    ipv6_list.push(s);
                }
            }
        }
    }
    let primary_ip = ipv4_list
        .first()
        .cloned()
        .or_else(|| ipv6_list.first().cloned())
        .unwrap_or_default();

    // 2. Run external & direct probes concurrently
    let redirect_fut = trace_redirects(&no_redirect_client, &full_url_str);
    let page_fut = fetch_main_page(&client, &full_url_str);
    // With no address there is nothing to look up: an empty address would
    // make these services describe Verdyx's own server instead.
    let ip_lookup = |url: String| {
        let client = client.clone();
        let known = !primary_ip.is_empty();
        async move {
            if known {
                fetch_json(&client, url, 4).await
            } else {
                None
            }
        }
    };
    let geo_ip_fut = ip_lookup(format!("https://ipwho.is/{primary_ip}"));
    let shodan_fut = ip_lookup(format!("https://internetdb.shodan.io/{primary_ip}"));
    let rdap_fut = fetch_json(&client, format!("https://rdap.org/domain/{root_domain}"), 5);
    let wayback_fut = fetch_json(
        &client,
        format!(
            "https://archive.org/wayback/available?url={}",
            urlencoding::encode(&full_url_str)
        ),
        4,
    );
    let crt_fut = enumerate_subdomains(&root_domain);
    let hibp_fut = fetch_json(
        &client,
        format!(
            "https://haveibeenpwned.com/api/v3/breaches?domain={}",
            urlencoding::encode(&root_domain)
        ),
        4,
    );

    let doh_a_fut = doh_query(&client, host.clone(), "A");
    let doh_aaaa_fut = doh_query(&client, host.clone(), "AAAA");
    let doh_mx_fut = doh_query(&client, root_domain.clone(), "MX");
    let doh_ns_fut = doh_query(&client, root_domain.clone(), "NS");
    let doh_txt_fut = doh_query(&client, root_domain.clone(), "TXT");
    let doh_cname_fut = doh_query(&client, host.clone(), "CNAME");
    let doh_caa_fut = doh_query(&client, root_domain.clone(), "CAA");
    let doh_soa_fut = doh_query(&client, root_domain.clone(), "SOA");
    let doh_dmarc_fut = doh_query(&client, format!("_dmarc.{root_domain}"), "TXT");

    let robots_fut = fetch_text(&client, format!("{origin}/robots.txt"), 3);
    let sitemap_fut = fetch_text(&client, format!("{origin}/sitemap.xml"), 3);
    let sectxt_fut = fetch_text(&client, format!("{origin}/.well-known/security.txt"), 3);
    // For the security grade: the certificate the site really serves, and
    // whether its domain can be used to spoof email (the findings scan's checks).
    let tls_fut = async {
        if parsed_url.scheme() == "https" {
            super::tls::tls_section(&host).await
        } else {
            Value::Null
        }
    };
    let email_fut = super::exposure::email_section(&root_domain);
    let legacy_tls_fut = async {
        if parsed_url.scheme() == "https" {
            super::site_probes::legacy_tls(&host).await
        } else {
            Value::Null
        }
    };
    let cors_fut = super::site_probes::cors(&client, &full_url_str);
    let email_extras_fut = super::site_probes::email_extras(&root_domain);

    let (
        redirect_chain,
        page_res,
        geo_json,
        shodan_json,
        rdap_json,
        wayback_json,
        enumeration,
        hibp_json,
        doh_a,
        doh_aaaa,
        doh_mx,
        doh_ns,
        doh_txt,
        doh_cname,
        doh_caa,
        doh_soa,
        doh_dmarc,
        robots_txt,
        sitemap_xml,
        security_txt,
        tls_report,
        email_report,
        legacy_tls_report,
        cors_report,
        email_extras_report,
    ) = tokio::join!(
        redirect_fut,
        page_fut,
        geo_ip_fut,
        shodan_fut,
        rdap_fut,
        wayback_fut,
        crt_fut,
        hibp_fut,
        doh_a_fut,
        doh_aaaa_fut,
        doh_mx_fut,
        doh_ns_fut,
        doh_txt_fut,
        doh_cname_fut,
        doh_caa_fut,
        doh_soa_fut,
        doh_dmarc_fut,
        robots_fut,
        sitemap_fut,
        sectxt_fut,
        tls_fut,
        email_fut,
        legacy_tls_fut,
        cors_fut,
        email_extras_fut,
    );

    // A lookup that failed is reported as unavailable, never as "nothing found".
    let geo_json = geo_json.filter(|g| g.get("success").and_then(|v| v.as_bool()) != Some(false));
    let geo_available = geo_json.is_some();
    let geo_json = geo_json.unwrap_or_else(|| json!({}));
    let shodan_available = shodan_json.is_some();
    let shodan_json = shodan_json.unwrap_or_else(|| json!({}));
    let rdap_available = rdap_json.is_some();
    let rdap_json = rdap_json.unwrap_or_else(|| json!({}));
    let wayback_available = wayback_json.is_some();
    let wayback_json = wayback_json.unwrap_or_else(|| json!({}));
    let hibp_available = hibp_json.is_some();
    let hibp_json = hibp_json.unwrap_or_else(|| json!([]));

    // Unpack HTTP response details
    let (
        is_up,
        status_code,
        response_time_ms,
        final_url,
        headers_list,
        headers_map,
        set_cookies,
        html_body,
    ) = page_res;

    // ── DNS Records, TXT, CAA, DNSSEC, DNS Server ─────────────────────────
    let a_records = extract_doh_answers(&doh_a);
    let aaaa_records = extract_doh_answers(&doh_aaaa);
    let mx_records = extract_doh_answers(&doh_mx);
    let ns_records = extract_doh_answers(&doh_ns);
    let txt_records = extract_doh_answers(&doh_txt);
    let cname_records = extract_doh_answers(&doh_cname);
    let caa_records = extract_doh_answers(&doh_caa);
    let soa_records = extract_doh_answers(&doh_soa);
    let dmarc_records = extract_doh_answers(&doh_dmarc);

    let dnssec_ad = doh_a.get("AD").and_then(|v| v.as_bool()).unwrap_or(false)
        || doh_ns.get("AD").and_then(|v| v.as_bool()).unwrap_or(false);

    // ── Email Configuration (MX, SPF, DMARC, DKIM) ────────────────────────
    let txt_strings: Vec<String> = txt_records
        .iter()
        .filter_map(|r| r.get("data").and_then(|d| d.as_str()).map(str::to_string))
        .collect();
    let spf_record = txt_strings
        .iter()
        .find(|s| s.to_lowercase().starts_with("v=spf1"))
        .cloned();
    let dmarc_record = dmarc_records
        .iter()
        .filter_map(|r| r.get("data").and_then(|d| d.as_str()).map(str::to_string))
        .find(|s| s.to_lowercase().contains("v=dmarc1"));

    // ── Cookies parsing ───────────────────────────────────────────────────
    let parsed_cookies: Vec<Value> = set_cookies
        .iter()
        .map(|raw_cookie| {
            let parts: Vec<&str> = raw_cookie.split(';').map(str::trim).collect();
            let name_val = parts.first().copied().unwrap_or("");
            let (name, val) = name_val.split_once('=').unwrap_or((name_val, ""));
            let lower_attrs: Vec<String> = parts.iter().skip(1).map(|s| s.to_lowercase()).collect();
            let secure = lower_attrs.iter().any(|a| a == "secure");
            let http_only = lower_attrs.iter().any(|a| a == "httponly");
            let same_site = parts
                .iter()
                .skip(1)
                .find_map(|a| {
                    let (k, v) = a.split_once('=')?;
                    if k.trim().eq_ignore_ascii_case("samesite") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "None (Unspecified)".to_string());
            let domain = parts.iter().skip(1).find_map(|a| {
                let (k, v) = a.split_once('=')?;
                if k.trim().eq_ignore_ascii_case("domain") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            });
            let path = parts
                .iter()
                .skip(1)
                .find_map(|a| {
                    let (k, v) = a.split_once('=')?;
                    if k.trim().eq_ignore_ascii_case("path") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "/".to_string());

            let scope = if secure && http_only && !same_site.contains("Unspecified") {
                "Strict / Hardened"
            } else if secure || http_only {
                "Moderate"
            } else {
                "Permissive"
            };

            json!({
                "name": name,
                "valuePreview": if val.len() > 24 { format!("{}…", &val[..24]) } else { val.to_string() },
                "secure": secure,
                "httpOnly": http_only,
                "sameSite": same_site,
                "domain": domain.unwrap_or_else(|| host.clone()),
                "path": path,
                "scopeRating": scope,
            })
        })
        .collect();

    // ── HTTP Security & HSTS & Firewall ───────────────────────────────────
    let hsts_header = headers_map.get("strict-transport-security").cloned();
    let csp_header = headers_map.get("content-security-policy").cloned();
    let xfo_header = headers_map.get("x-frame-options").cloned();
    let xcto_header = headers_map.get("x-content-type-options").cloned();
    let ref_header = headers_map.get("referrer-policy").cloned();
    let perm_header = headers_map.get("permissions-policy").cloned();
    let coop_header = headers_map.get("cross-origin-opener-policy").cloned();

    let mut sec_score = 0;
    if hsts_header.is_some() {
        sec_score += 25;
    }
    if csp_header.is_some() {
        sec_score += 25;
    }
    if xfo_header.is_some() {
        sec_score += 15;
    }
    if xcto_header.is_some() {
        sec_score += 15;
    }
    if ref_header.is_some() {
        sec_score += 10;
    }
    if perm_header.is_some() {
        sec_score += 10;
    }
    let sec_grade = match sec_score {
        90..=100 => "A+",
        80..=89 => "A",
        65..=79 => "B",
        50..=64 => "C",
        30..=49 => "D",
        _ => "F",
    };

    let hsts_info = if let Some(ref h) = hsts_header {
        let lower = h.to_lowercase();
        let max_age = lower
            .split(';')
            .find_map(|part| {
                let (k, v) = part.trim().split_once('=')?;
                if k.trim() == "max-age" {
                    v.trim().parse::<u64>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        json!({
            "enabled": true,
            "header": h,
            "maxAgeSeconds": max_age,
            "includeSubDomains": lower.contains("includesubdomains"),
            "preload": lower.contains("preload"),
            "status": if max_age >= 31536000 { "Strong (>= 1 year)" } else { "Short max-age" }
        })
    } else {
        json!({
            "enabled": false,
            "header": null,
            "maxAgeSeconds": 0,
            "includeSubDomains": false,
            "preload": false,
            "status": "HSTS header not present"
        })
    };

    // WAF / Firewall detection
    let server_banner = headers_map
        .get("server")
        .cloned()
        .unwrap_or_else(|| "Unknown".to_string());
    let mut detected_wafs = Vec::new();
    if headers_map.contains_key("cf-ray") || server_banner.to_lowercase().contains("cloudflare") {
        detected_wafs.push("Cloudflare WAF / CDN");
    }
    if headers_map.contains_key("x-amz-cf-id") || headers_map.contains_key("x-amzn-requestid") {
        detected_wafs.push("AWS CloudFront / AWS WAF");
    }
    if headers_map.contains_key("x-fastly-request-id") || headers_map.contains_key("x-served-by") {
        detected_wafs.push("Fastly Edge CDN");
    }
    if headers_map.contains_key("x-akamai-transformed")
        || server_banner.to_lowercase().contains("akamaighost")
    {
        detected_wafs.push("Akamai Kona Site Defender");
    }
    if headers_map.contains_key("x-vercel-id") || server_banner.to_lowercase().contains("vercel") {
        detected_wafs.push("Vercel Edge Network");
    }
    if headers_map.contains_key("x-nf-request-id")
        || server_banner.to_lowercase().contains("netlify")
    {
        detected_wafs.push("Netlify Edge");
    }
    if server_banner.to_lowercase().contains("gws") || headers_map.contains_key("x-goog-generation")
    {
        detected_wafs.push("Google Front End (GFE) / Cloud Armor");
    }

    // ── HTML DOM Analysis (Links, Social, Tech Stack, Mixed Content, SRI, Trackers) ──
    let html_analysis = analyze_html_document(&html_body, &host, &origin, &headers_map);
    let favicon_info = favicon_record(
        html_analysis.get("faviconHref").and_then(|v| v.as_str()),
        &origin,
        &host,
    )
    .await;

    // ── Certificate Transparency (SSL Cert & Subdomains) ──────────────────
    let ssl_cert_info = ssl_certificate(&enumeration, &host);
    const SUBDOMAINS_SHOWN: usize = 200;

    // ── RDAP / WHOIS & Domain Info ────────────────────────────────────────
    let (whois_info, domain_info) = parse_rdap(&rdap_json, &root_domain);

    // ── Shodan InternetDB (Open Ports, Associated Hosts, Vulnerabilities) ─
    // No guessed ports: if Shodan has nothing, the list is empty.
    let open_ports: Vec<u64> = shodan_json
        .get("ports")
        .and_then(|p| p.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_u64()).collect())
        .unwrap_or_default();
    let associated_hosts: Vec<String> = shodan_json
        .get("hostnames")
        .and_then(|h| h.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let cpes: Vec<String> = shodan_json
        .get("cpes")
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let vulns: Vec<String> = shodan_json
        .get("vulns")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let shodan_tags: Vec<String> = shodan_json
        .get("tags")
        .and_then(|t| t.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    // ── Crawl Rules (robots.txt), Sitemap, Security.txt ───────────────────
    let crawl_rules = parse_robots_txt(&robots_txt);
    let sitemap_info = parse_sitemap_xml(&sitemap_xml, &origin);
    let security_txt_info = parse_security_txt(&security_txt);

    // ── Carbon Footprint & Quality Metrics ────────────────────────────────
    let page_bytes = html_body.len();
    // Sustainable Web Design model (~0.81 kWh/GB, 442g CO2/kWh global grid average)
    let gb = (page_bytes.max(1024) as f64) / (1024.0 * 1024.0 * 1024.0);
    let energy_kwh = gb * 0.81;
    let co2_grams = energy_kwh * 442.0;
    let carbon_rating = if co2_grams < 0.095 {
        "A+"
    } else if co2_grams < 0.186 {
        "A"
    } else if co2_grams < 0.341 {
        "B"
    } else if co2_grams < 0.493 {
        "C"
    } else if co2_grams < 0.656 {
        "D"
    } else {
        "E"
    };

    // ── Archive History (Wayback Machine) ─────────────────────────────────
    let closest = &wayback_json["archived_snapshots"]["closest"];
    let archive_info = json!({
        "lookupAvailable": wayback_available,
        "available": closest.get("available").and_then(|v| v.as_bool()).unwrap_or(false),
        "lastSnapshotUrl": closest.get("url").and_then(|v| v.as_str()),
        "timestamp": closest.get("timestamp").and_then(|v| v.as_str()),
        "status": closest.get("status").and_then(|v| v.as_str()),
        "waybackOverviewUrl": format!("https://web.archive.org/web/*/{full_url_str}"),
    });

    // ── Data Breaches (HIBP public domain lookup) ─────────────────────────
    let breaches_list: Vec<Value> = hibp_json
        .as_array()
        .map(|arr| {
            arr.iter()
                .take(15)
                .map(|b| {
                    json!({
                        "name": b.get("Name").and_then(|v| v.as_str()).unwrap_or(""),
                        "title": b.get("Title").and_then(|v| v.as_str()).unwrap_or(""),
                        "breachDate": b.get("BreachDate").and_then(|v| v.as_str()).unwrap_or(""),
                        "pwnCount": b.get("PwnCount").and_then(|v| v.as_u64()).unwrap_or(0),
                        "isVerified": b.get("IsVerified").and_then(|v| v.as_bool()).unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    // ── Malware & Phishing + Block Detection ──────────────────────────────
    let suspicious_keywords = [
        "login",
        "verify",
        "secure-update",
        "wallet-connect",
        "account-unlock",
        "free-claim",
    ];
    let matched_phish_tokens: Vec<&str> = suspicious_keywords
        .iter()
        .copied()
        .filter(|kw| full_url_str.to_lowercase().contains(kw))
        .collect();
    let is_punycode = host.starts_with("xn--") || host.contains(".xn--");
    let phish_risk = if is_punycode || matched_phish_tokens.len() >= 2 {
        "Elevated"
    } else if !matched_phish_tokens.is_empty() {
        "Low / Watch"
    } else {
        "Clean"
    };

    let isp_name = geo_json
        .get("connection")
        .and_then(|c| c.get("isp"))
        .and_then(|v| v.as_str());
    let asn_num = geo_json
        .get("connection")
        .and_then(|c| c.get("asn"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let org_name = geo_json
        .get("connection")
        .and_then(|c| c.get("org"))
        .and_then(|v| v.as_str());
    let country = geo_json.get("country").and_then(|v| v.as_str());
    let city = geo_json.get("city").and_then(|v| v.as_str());
    let region = geo_json.get("region").and_then(|v| v.as_str());

    let tls_enabled = final_url.starts_with("https://") || parsed_url.scheme() == "https";

    let encoded_shot_url = urlencoding::encode(&full_url_str);
    let screenshot_url = format!("https://s0.wp.com/mshots/v1/{encoded_shot_url}?w=1280");

    // A site first reached over http:// that redirects to https:// is graded
    // on the HTTPS page; the TLS handshake follows it there.
    let https_host = reqwest::Url::parse(&final_url)
        .ok()
        .filter(|u| u.scheme() == "https")
        .and_then(|u| u.host_str().map(str::to_string));
    let tls_report = match https_host {
        Some(h) if tls_report.is_null() => super::tls::tls_section(&h).await,
        _ => tls_report,
    };
    // Probes that need the page: its own scripts' source maps, and the
    // software versions it shows (the findings scan's CVE check).
    let scripts = super::web_recon::first_party_scripts(&html_body, &final_url, &root_domain);
    let (source_maps_report, components_report) =
        tokio::join!(super::site_probes::source_maps(&client, &scripts), async {
            if is_up && status_code < 400 {
                super::cve::cve_section(&final_url, &host).await
            } else {
                Value::Null
            }
        });

    let security_grade = super::site_grade::grade_site(&super::site_grade::SiteFacts {
        reachable: is_up,
        status: status_code,
        final_url: final_url.clone(),
        headers: headers_map.clone(),
        cookies: set_cookies.clone(),
        mixed_content: html_analysis["mixedContentSri"]["mixedContentUrls"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        tls: tls_report.clone(),
        email: email_report.clone(),
        open_ports: shodan_available.then(|| open_ports.clone()),
        host_cves: shodan_available.then(|| vulns.clone()),
        dnssec: dnssec_ad,
        caa: !caa_records.is_empty(),
        security_txt: security_txt_info
            .get("present")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        legacy_tls: legacy_tls_report.clone(),
        cors: cors_report.clone(),
        source_maps: source_maps_report.clone(),
        email_extras: email_extras_report.clone(),
        has_mx: !mx_records.is_empty(),
        components: components_report.clone(),
        forms: html_analysis["forms"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
    });

    let mut report = json!({
        "targetUrl": full_url_str,
        "finalUrl": final_url,
        "host": host,
        "rootDomain": root_domain,
        "scanDurationMs": started.elapsed().as_millis() as u64,
        "scannedAt": chrono::Utc::now().to_rfc3339(),

        // Security grade, A to F, with a fix for every finding.
        "securityGrade": security_grade,
        // The certificate as actually served, and email spoofing protection.
        "tlsHandshake": tls_report,
        "emailSecurity": email_report,
        "legacyTls": legacy_tls_report,
        "cors": cors_report,
        "sourceMaps": source_maps_report,
        "emailExtras": email_extras_report,
        "components": components_report,

        // 1. IP Info
        "ipInfo": {
            "primaryIp": primary_ip,
            "ipv4Addresses": ipv4_list,
            "ipv6Addresses": ipv6_list,
            "hostname": host,
            "ipVersion": if !ipv4_list.is_empty() { "IPv4" } else if !ipv6_list.is_empty() { "IPv6" } else { "Unresolved" },
        },

        // 2. Server Location
        "serverLocation": {
            "available": geo_available,
            "source": "ipwho.is",
            "country": country,
            "countryCode": geo_json.get("country_code").and_then(|v| v.as_str()).unwrap_or(""),
            "region": region,
            "city": city,
            "latitude": geo_json.get("latitude").and_then(|v| v.as_f64()),
            "longitude": geo_json.get("longitude").and_then(|v| v.as_f64()),
            "timezone": geo_json.get("timezone").and_then(|t| t.get("id")).and_then(|v| v.as_str()),
            "isp": isp_name,
            "org": org_name,
        },

        // 3. Server Status
        "serverStatus": {
            "isUp": is_up,
            "statusCode": status_code,
            "responseTimeMs": response_time_ms,
            "contentLengthBytes": page_bytes,
            "contentType": headers_map.get("content-type").cloned(),
        },

        // 4. Server Info
        "serverInfo": {
            "serverBanner": server_banner,
            "poweredBy": headers_map.get("x-powered-by").cloned(),
            "asn": if asn_num > 0 { format!("AS{asn_num}") } else { "N/A".to_string() },
            "isp": isp_name,
            "organization": org_name,
            "cpes": cpes,
            "tags": shodan_tags,
        },

        // 5. Open Ports
        "openPorts": {
            "available": shodan_available,
            "ports": open_ports,
            "totalOpen": open_ports.len(),
            "source": "Shodan InternetDB",
        },

        // 6. Associated Hosts
        "associatedHosts": {
            "available": shodan_available,
            "hostnames": associated_hosts,
            "count": associated_hosts.len(),
        },

        // 7. Vulnerabilities
        "vulnerabilities": {
            "available": shodan_available,
            "cves": vulns,
            "count": vulns.len(),
            "status": if !shodan_available { "Shodan InternetDB was unavailable" } else if vulns.is_empty() { "No known CVEs linked on Shodan InternetDB" } else { "CVEs identified on host services" },
        },

        // 8. Redirect Chain
        "redirectChain": {
            "hops": redirect_chain,
            "totalRedirects": redirect_chain.len().saturating_sub(1),
        },

        // 9. Headers
        "headers": {
            "count": headers_list.len(),
            "items": headers_list,
        },

        // 10. Cookies
        "cookies": {
            "count": parsed_cookies.len(),
            "items": parsed_cookies,
        },

        // 11. HTTP Security
        "httpSecurity": {
            "grade": sec_grade,
            "score": sec_score,
            "contentSecurityPolicy": csp_header.is_some(),
            "strictTransportSecurity": hsts_header.is_some(),
            "xFrameOptions": xfo_header.clone(),
            "xContentTypeOptions": xcto_header.clone(),
            "referrerPolicy": ref_header.clone(),
            "permissionsPolicy": perm_header.is_some(),
            "crossOriginOpenerPolicy": coop_header.clone(),
        },

        // 12. HSTS
        "hsts": hsts_info,

        // 13. Firewall
        "firewall": {
            "detected": !detected_wafs.is_empty(),
            "providers": if detected_wafs.is_empty() { vec!["None detected"] } else { detected_wafs },
            "serverHeader": server_banner,
        },

        // 14. DNS Records
        "dnsRecords": {
            "A": a_records,
            "AAAA": aaaa_records,
            "MX": mx_records,
            "NS": ns_records,
            "CNAME": cname_records,
            "SOA": soa_records,
        },

        // 15. TXT Records
        "txtRecords": {
            "count": txt_records.len(),
            "entries": txt_strings,
        },

        // 16. CAA Records
        "caaRecords": {
            "count": caa_records.len(),
            "records": caa_records,
            "restrictsIssuers": !caa_records.is_empty(),
        },

        // 17. DNSSEC
        "dnssec": {
            "enabled": dnssec_ad,
            "authenticatedDataFlag": dnssec_ad,
            "resolver": "Cloudflare 1.1.1.1 DoH",
            "status": if dnssec_ad { "Signed & Validated (AD=true)" } else { "Unsigned (AD=false)" },
        },

        // 18. DNS Server
        "dnsServer": {
            "authoritativeNameservers": ns_records.iter().filter_map(|r| r.get("data").and_then(|v| v.as_str())).collect::<Vec<_>>(),
        },

        // 19. Email Configuration
        "emailConfiguration": {
            "mxRecords": mx_records.iter().filter_map(|r| r.get("data").and_then(|v| v.as_str())).collect::<Vec<_>>(),
            "spfRecord": spf_record,
            "dmarcRecord": dmarc_record,
            "mailHardened": spf_record.is_some() && dmarc_record.is_some(),
        },

        // 20. Whois Lookup
        "whoisLookup": whois_info,

        // 21. Domain Info
        "domainInfo": domain_info,

        // 22. SSL Certificate
        "sslCertificate": ssl_cert_info,

        // 23. TLS Connection. This check doesn't inspect the handshake, so the
        // negotiated protocol, cipher and ALPN are not reported rather than guessed.
        "tlsConnection": {
            "tlsEnabled": tls_enabled,
            "protocol": null,
            "cipherSuite": null,
            "alpn": null,
            "measured": false,
        },

        // 24. TLS Security Audit: only facts this check observed.
        "tlsSecurityAudit": {
            "httpsEnforced": tls_enabled,
            "hstsPresent": hsts_header.is_some(),
            "caaPresent": !caa_records.is_empty(),
        },

        // 25. TLS Client Compatibility: not tested, so no client list.
        "tlsClientCompatibility": {
            "clients": [],
            "measured": false,
        },

        // 26. Subdomains
        "subdomains": {
            "available": enumeration.available,
            "count": enumeration.total,
            "items": enumeration.subdomains.iter().take(SUBDOMAINS_SHOWN).collect::<Vec<_>>(),
            "truncated": enumeration.total > SUBDOMAINS_SHOWN,
            "source": enumeration.source,
            "error": enumeration.error,
        },

        // 27. Crawl Rules
        "crawlRules": crawl_rules,

        // 28. Sitemap
        "sitemap": sitemap_info,

        // 29. Security.txt
        "securityTxt": security_txt_info,

        // 30. Tech Stack
        "techStack": html_analysis["techStack"],

        // 31. Linked Pages
        "linkedPages": html_analysis["linkedPages"],

        // 32. Social Tags
        "socialTags": html_analysis["socialTags"],

        // 33. Social Presence
        "socialPresence": html_analysis["socialPresence"],

        // 34. Mixed Content & SRI
        "mixedContentSri": html_analysis["mixedContentSri"],

        // 35. Trackers & Third Parties
        "trackersThirdParties": html_analysis["trackersThirdParties"],

        // 36. Quality Metrics
        "qualityMetrics": {
            "responseTimeMs": response_time_ms,
            "hasTitle": html_analysis["hasTitle"],
            "hasMetaDescription": html_analysis["hasMetaDescription"],
            "hasViewport": html_analysis["hasViewport"],
            "hasLang": html_analysis["hasLang"],
            "imagesMissingAlt": html_analysis["imagesMissingAlt"],
            "mixedContentCount": html_analysis["mixedContentCount"],
        },

        // 37. Carbon Footprint
        "carbonFootprint": {
            "pageBytes": page_bytes,
            "co2GramsPerView": format!("{:.4}", co2_grams),
            "energyKwhPerView": format!("{:.6}", energy_kwh),
            "rating": carbon_rating,
            "annualCo2GramsPer10kMonthly": format!("{:.1}", co2_grams * 120_000.0),
        },

        // 38. Archive History
        "archiveHistory": archive_info,
        "whoisAvailable": rdap_available,

        // 41. Malware & Phishing
        "malwarePhishing": {
            "riskLevel": phish_risk,
            "punycodeHomograph": is_punycode,
            "suspiciousUrlKeywords": matched_phish_tokens,
            "httpsUsed": tls_enabled,
            "verdict": if phish_risk == "Clean" { "No phishing or malware indicators detected" } else { "URL contains sensitive authentication/impersonation keywords" },
        },

        // 42. Data Breaches
        "dataBreaches": {
            "available": hibp_available,
            "count": breaches_list.len(),
            "breaches": breaches_list,
            "source": "Have I Been Pwned (Domain Breach Index)",
        },

        // 44. DOM phishing inspector (script-stripped snapshot, not a browser)
        "domInspector": {
            "forms": html_analysis["forms"].clone(),
            "passwordInputCount": html_analysis["passwordInputCount"].clone(),
            "credentialHarvesting": html_analysis["credentialHarvesting"].clone(),
            "crossOriginFormAction": html_analysis["crossOriginFormAction"].clone(),
            "externalScripts": html_analysis["externalScripts"].clone(),
            "inlineScriptCount": html_analysis["inlineScriptCount"].clone(),
            "previewHtml": html_analysis["previewHtml"].clone(),
            "previewNote": "Script-stripped snapshot of the HTML fetched for this scan. Scripts, iframes, objects, and inline event handlers are removed. JavaScript is not executed."
        },

        // 45. Favicon MurmurHash3 (Shodan http.favicon.hash construction)
        "favicon": favicon_info,

        // 46. External thumbnail. Not a Verdyx headless browser.
        "screenshot": {
            "imageUrl": screenshot_url,
            "targetUrl": full_url_str,
            "source": "WordPress mShots",
            "note": "External thumbnail rendered by WordPress mShots. The safe snapshot is domInspector.previewHtml."
        }
    });
    // The tester's view of the same observations. Read after the grade,
    // which it draws on.
    // Only for a page that loaded: an error page or bot wall isn't the site.
    report["attackSurface"] = if is_up && status_code < 400 {
        serde_json::to_value(super::attack_surface::assess(
            &report,
            &html_body,
            &set_cookies,
        ))
        .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Ok(report)
}

/// The JSON body, `{}` when the service says it has no record (404), or
/// `None` when the lookup failed, so a failure is never shown as "nothing".
async fn fetch_json(client: &reqwest::Client, url: String, timeout_secs: u64) -> Option<Value> {
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(timeout_secs))
        .send()
        .await
        .ok()?;
    if resp.status() == StatusCode::NOT_FOUND {
        return Some(json!({}));
    }
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<Value>().await.ok()
}

async fn fetch_text(client: &reqwest::Client, url: String, timeout_secs: u64) -> Option<String> {
    match client
        .get(&url)
        .timeout(Duration::from_secs(timeout_secs))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp.text().await.ok(),
        _ => None,
    }
}

async fn trace_redirects(client: &reqwest::Client, start_url: &str) -> Vec<Value> {
    let mut hops = Vec::new();
    let mut current = start_url.to_string();

    for step in 1..=6 {
        let hop_start = Instant::now();
        if let Err(why) = check_url(&current) {
            hops.push(json!({
                "step": step,
                "url": current,
                "statusCode": 0,
                "error": format!("Not followed: {why}"),
                "latencyMs": 0,
            }));
            break;
        }
        match client.get(&current).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let latency = hop_start.elapsed().as_millis() as u64;
                let location = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);

                hops.push(json!({
                    "step": step,
                    "url": current,
                    "statusCode": status,
                    "location": location,
                    "latencyMs": latency,
                }));

                if (300..400).contains(&status) {
                    if let Some(loc) = location {
                        if let Ok(resolved) =
                            reqwest::Url::parse(&current).and_then(|base| base.join(&loc))
                        {
                            current = resolved.to_string();
                            continue;
                        }
                    }
                }
                break;
            }
            Err(e) => {
                hops.push(json!({
                    "step": step,
                    "url": current,
                    "statusCode": 0,
                    "error": e.to_string(),
                    "latencyMs": hop_start.elapsed().as_millis() as u64,
                }));
                break;
            }
        }
    }
    hops
}

#[allow(clippy::type_complexity)]
async fn fetch_main_page(
    client: &reqwest::Client,
    url: &str,
) -> (
    bool,
    u16,
    u64,
    String,
    Vec<Value>,
    std::collections::HashMap<String, String>,
    Vec<String>,
    String,
) {
    let start = Instant::now();
    match client.get(url).send().await {
        Ok(resp) => {
            let latency = start.elapsed().as_millis() as u64;
            let status = resp.status().as_u16();
            let final_url = resp.url().to_string();
            let mut headers_list = Vec::new();
            let mut headers_map = std::collections::HashMap::new();
            let mut set_cookies = Vec::new();

            for (k, v) in resp.headers().iter() {
                let key = k.as_str().to_lowercase();
                let val = v.to_str().unwrap_or("").to_string();
                if key == "set-cookie" {
                    set_cookies.push(val.clone());
                }
                headers_list.push(json!({ "name": k.as_str(), "value": val }));
                headers_map.insert(key, val);
            }

            let body = resp
                .bytes()
                .await
                .map(|b| String::from_utf8_lossy(&b[..b.len().min(250_000)]).to_string())
                .unwrap_or_default();

            (
                status > 0 && status < 500,
                status,
                latency,
                final_url,
                headers_list,
                headers_map,
                set_cookies,
                body,
            )
        }
        Err(_) => (
            false,
            0,
            start.elapsed().as_millis() as u64,
            url.to_string(),
            Vec::new(),
            std::collections::HashMap::new(),
            Vec::new(),
            String::new(),
        ),
    }
}

fn analyze_html_document(
    html: &str,
    host: &str,
    origin: &str,
    headers: &std::collections::HashMap<String, String>,
) -> Value {
    let lower_html = html.to_lowercase();

    // Title & meta
    let title_re = Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap();
    let title = title_re
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string());

    let extract_meta = |name_or_prop: &str| -> Option<String> {
        let pattern = format!(
            r#"(?is)<meta[^>]+(?:name|property)=["']{name_or_prop}["'][^>]+content=["']([^"']+)["']"#
        );
        let re = Regex::new(&pattern).ok()?;
        re.captures(html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string())
    };

    let description = extract_meta("description");
    let viewport = extract_meta("viewport");
    let og_title = extract_meta("og:title");
    let og_desc = extract_meta("og:description");
    let og_image = extract_meta("og:image");
    let og_type = extract_meta("og:type");
    let twitter_card = extract_meta("twitter:card");
    let twitter_site = extract_meta("twitter:site");

    let has_lang = lower_html.contains("<html") && lower_html.contains("lang=");

    // Anchor links (internal vs external)
    let href_re = Regex::new(r#"(?i)<a[^>]+href=["']([^"'#]+)["']"#).unwrap();
    let mut internal_links = Vec::new();
    let mut external_links = Vec::new();
    let mut social_profiles = Vec::new();

    for cap in href_re.captures_iter(html).take(200) {
        if let Some(m) = cap.get(1) {
            let link = m.as_str().trim();
            if link.starts_with("javascript:")
                || link.starts_with("mailto:")
                || link.starts_with("tel:")
            {
                continue;
            }
            if link.starts_with('/') {
                let full = format!("{origin}{link}");
                if !internal_links.contains(&full) && internal_links.len() < 30 {
                    internal_links.push(full);
                }
            } else if let Ok(u) = reqwest::Url::parse(link) {
                let lhost = u.host_str().unwrap_or("").to_lowercase();
                if lhost == host || lhost.ends_with(&format!(".{host}")) {
                    if !internal_links.contains(&link.to_string()) && internal_links.len() < 30 {
                        internal_links.push(link.to_string());
                    }
                } else {
                    if !external_links.contains(&link.to_string()) && external_links.len() < 30 {
                        external_links.push(link.to_string());
                    }
                    for (platform, domain_kw) in [
                        ("GitHub", "github.com"),
                        ("X / Twitter", "twitter.com"),
                        ("X / Twitter", "x.com"),
                        ("LinkedIn", "linkedin.com"),
                        ("Discord", "discord.gg"),
                        ("Discord", "discord.com"),
                        ("YouTube", "youtube.com"),
                        ("Instagram", "instagram.com"),
                        ("Facebook", "facebook.com"),
                    ] {
                        if lhost.contains(domain_kw) {
                            let entry = json!({ "platform": platform, "url": link });
                            if !social_profiles.contains(&entry) {
                                social_profiles.push(entry);
                            }
                        }
                    }
                }
            }
        }
    }

    // Script tags: Mixed Content, SRI, Trackers, inline vs external
    let script_re = Regex::new(r"(?is)<script\b([^>]*)>").unwrap();
    let src_re = Regex::new(r#"(?i)src=["']([^"']+)["']"#).unwrap();
    let mut sri_protected = 0u64;
    let mut sri_missing = 0u64;
    let mut missing_sri_urls = Vec::new();
    let mut mixed_content = Vec::new();
    let mut third_party_hosts = HashSet::new();
    let mut detected_trackers = Vec::new();
    let mut external_scripts = Vec::new();
    let mut inline_scripts = 0u64;

    for cap in script_re.captures_iter(html) {
        if let Some(attrs) = cap.get(1).map(|m| m.as_str()) {
            if let Some(src) = src_re
                .captures(attrs)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
            {
                if external_scripts.len() < 25 {
                    external_scripts.push(src.to_string());
                }
                if origin.starts_with("https://") && src.starts_with("http://") {
                    mixed_content.push(src.to_string());
                }
                if src.starts_with("http://") || src.starts_with("https://") {
                    if attrs.to_lowercase().contains("integrity=") {
                        sri_protected += 1;
                    } else {
                        sri_missing += 1;
                        if missing_sri_urls.len() < 10 {
                            missing_sri_urls.push(src.to_string());
                        }
                    }
                    if let Ok(u) = reqwest::Url::parse(src) {
                        if let Some(shost) = u.host_str() {
                            if shost != host {
                                third_party_hosts.insert(shost.to_lowercase());
                            }
                        }
                    }
                }
            } else if !attrs.to_lowercase().contains("src=") {
                inline_scripts += 1;
            }
        }
    }

    for (tracker_name, kw) in [
        ("Google Analytics", "google-analytics.com"),
        ("Google Tag Manager", "googletagmanager.com"),
        (
            "Cloudflare Browser Insights",
            "static.cloudflareinsights.com",
        ),
        ("Meta / Facebook Pixel", "connect.facebook.net"),
        ("Hotjar", "static.hotjar.com"),
        ("Segment Analytics", "cdn.segment.com"),
        ("Mixpanel", "cdn.mxpnl.com"),
        ("Sentry Telemetry", "browser.sentry-cdn.com"),
        ("Stripe JS", "js.stripe.com"),
    ] {
        if lower_html.contains(kw) {
            detected_trackers.push(tracker_name);
        }
    }

    // Images alt audit
    let img_re = Regex::new(r"(?is)<img([^>]+)>").unwrap();
    let mut total_imgs = 0u64;
    let mut missing_alt = 0u64;
    for cap in img_re.captures_iter(html) {
        total_imgs += 1;
        let attrs = cap
            .get(1)
            .map(|m| m.as_str().to_lowercase())
            .unwrap_or_default();
        if !attrs.contains("alt=") {
            missing_alt += 1;
        }
    }

    // Tech stack detection
    let mut stack = Vec::new();
    if let Some(srv) = headers.get("server") {
        stack.push(json!({ "name": srv, "category": "Web Server" }));
    }
    if let Some(pwr) = headers.get("x-powered-by") {
        stack.push(json!({ "name": pwr, "category": "Runtime" }));
    }
    // Markers specific enough not to match ordinary page text.
    for (tech, cat, markers) in [
        (
            "Next.js",
            "Frontend Framework",
            &["/_next/static", "__next_data__"][..],
        ),
        (
            "React",
            "UI Library",
            &["data-reactroot", "react-dom", "__react"][..],
        ),
        (
            "Vue.js",
            "Frontend Framework",
            &["data-v-app", "__vue", "vue.runtime"][..],
        ),
        ("Nuxt", "Frontend Framework", &["/_nuxt/", "__nuxt"][..]),
        ("Angular", "Frontend Framework", &["ng-version="][..]),
        (
            "Svelte",
            "Frontend Framework",
            &["class=\"svelte-", "__sveltekit"][..],
        ),
        ("WordPress", "CMS", &["/wp-content/", "/wp-includes/"][..]),
        ("Shopify", "E-Commerce", &["cdn.shopify.com"][..]),
        (
            "Webflow",
            "CMS",
            &["data-wf-site", "assets.website-files.com"][..],
        ),
        (
            "Bootstrap",
            "CSS Framework",
            &["bootstrap.min.css", "bootstrap.min.js", "bootstrap.bundle"][..],
        ),
        (
            "jQuery",
            "JavaScript Library",
            &["jquery.min.js", "jquery-3.", "jquery.js"][..],
        ),
        (
            "Cloudflare",
            "CDN & Edge",
            &["/cdn-cgi/", "cdnjs.cloudflare.com"][..],
        ),
    ] {
        if markers.iter().any(|m| lower_html.contains(m)) {
            stack.push(json!({ "name": tech, "category": cat }));
        }
    }

    let form_re = Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").unwrap();
    let input_re = Regex::new(r"(?is)<input\b([^>]*)/?>").unwrap();
    let password_re =
        Regex::new(r#"(?i)\btype\s*=\s*(?:"password"|'password'|password\b)"#).unwrap();
    let mut forms = Vec::new();
    let mut cross_origin_form = false;
    let mut form_password_inputs = 0u64;

    for cap in form_re.captures_iter(html).take(12) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let body = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let action = html_attr(attrs, "action").unwrap_or_default();
        let method = html_attr(attrs, "method")
            .unwrap_or_else(|| "GET".to_string())
            .to_uppercase();
        let mut inputs = Vec::new();
        let mut password_inputs = 0u64;
        for icap in input_re.captures_iter(body).take(30) {
            let iattrs = icap.get(1).map(|m| m.as_str()).unwrap_or("");
            let itype = html_attr(iattrs, "type")
                .unwrap_or_else(|| "text".to_string())
                .to_lowercase();
            let name = html_attr(iattrs, "name")
                .or_else(|| html_attr(iattrs, "id"))
                .unwrap_or_default();
            if itype == "password" {
                password_inputs += 1;
            }
            if inputs.len() < 12 {
                inputs.push(json!({ "type": itype, "name": name }));
            }
        }
        form_password_inputs += password_inputs;
        let off_host = action_host(&action, origin, host)
            .map(|h| h != host)
            .unwrap_or(false);
        if off_host {
            cross_origin_form = true;
        }
        forms.push(json!({
            "action": action,
            "method": method,
            "passwordInputs": password_inputs,
            "offHostAction": off_host,
            "inputs": inputs,
        }));
    }

    let document_password_inputs = password_re.find_iter(html).count() as u64;
    let password_input_count = document_password_inputs.max(form_password_inputs);

    let mut favicon_href: Option<String> = None;
    let link_re = Regex::new(r"(?is)<link\b([^>]+)>").unwrap();
    for cap in link_re.captures_iter(html) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let rel = html_attr(attrs, "rel").unwrap_or_default().to_lowercase();
        let tokens: Vec<&str> = rel.split_whitespace().collect();
        let is_icon = tokens
            .iter()
            .any(|t| *t == "icon" || *t == "shortcut" || t.contains("icon"));
        if !is_icon {
            continue;
        }
        let Some(href) = html_attr(attrs, "href") else {
            continue;
        };
        let preferred = tokens.iter().any(|t| *t == "icon" || *t == "shortcut");
        if preferred {
            favicon_href = Some(href);
            break;
        }
        if favicon_href.is_none() {
            favicon_href = Some(href);
        }
    }

    let preview_html = strip_active_html(html);

    json!({
        "hasTitle": title.is_some(),
        "hasMetaDescription": description.is_some(),
        "hasViewport": viewport.is_some(),
        "hasLang": has_lang,
        "imagesTotal": total_imgs,
        "imagesMissingAlt": missing_alt,
        "mixedContentCount": mixed_content.len(),
        "techStack": {
            "count": stack.len(),
            "technologies": stack,
        },
        "linkedPages": {
            "internalCount": internal_links.len(),
            "externalCount": external_links.len(),
            "internal": internal_links,
            "external": external_links,
        },
        "socialTags": {
            "title": title,
            "description": description,
            "ogTitle": og_title,
            "ogDescription": og_desc,
            "ogImage": og_image,
            "ogType": og_type,
            "twitterCard": twitter_card,
            "twitterSite": twitter_site,
        },
        "socialPresence": {
            "count": social_profiles.len(),
            "profiles": social_profiles,
        },
        "mixedContentSri": {
            "mixedContentCount": mixed_content.len(),
            "mixedContentUrls": mixed_content,
            "sriProtectedScripts": sri_protected,
            "sriMissingScripts": sri_missing,
            "missingSriUrls": missing_sri_urls,
        },
        "trackersThirdParties": {
            "detectedTrackers": detected_trackers,
            "thirdPartyScriptHosts": third_party_hosts.into_iter().collect::<Vec<_>>(),
        },
        "forms": forms,
        "passwordInputCount": password_input_count,
        "credentialHarvesting": password_input_count > 0,
        "crossOriginFormAction": cross_origin_form,
        "externalScripts": external_scripts,
        "inlineScriptCount": inline_scripts,
        "faviconHref": favicon_href,
        "previewHtml": preview_html,
    })
}

/// The host's certificate as recorded in certificate transparency logs, or
/// `available: false`. Nothing is filled in when the logs have no match.
fn ssl_certificate(enumeration: &super::web_recon::Enumeration, host: &str) -> Value {
    match certificate_for_host(&enumeration.certs, host) {
        Some(cert) => json!({
            "available": true,
            "source": enumeration.source,
            "fromLogs": true,
            "commonName": cert.names.iter().find(|n| name_covers(n, host)).or(cert.names.first()),
            "names": cert.names.iter().take(20).collect::<Vec<_>>(),
            "issuer": cert.issuer,
            "notBefore": cert.not_before,
            "notAfter": cert.not_after,
        }),
        None => json!({
            "available": false,
            "source": enumeration.source,
            "fromLogs": true,
            "note": if enumeration.available {
                "No certificate for this host was found in the certificate transparency logs."
            } else {
                "The certificate transparency logs couldn't be reached."
            },
        }),
    }
}

fn parse_rdap(rdap: &Value, root_domain: &str) -> (Value, Value) {
    let handle = rdap
        .get("handle")
        .and_then(|v| v.as_str())
        .unwrap_or(root_domain);
    let status_list: Vec<String> = rdap
        .get("status")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut reg_date = None;
    let mut exp_date = None;
    let mut updated_date = None;
    if let Some(events) = rdap.get("events").and_then(|e| e.as_array()) {
        for ev in events {
            let action = ev.get("eventAction").and_then(|v| v.as_str()).unwrap_or("");
            let date = ev
                .get("eventDate")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            match action {
                "registration" => reg_date = date,
                "expiration" => exp_date = date,
                "last changed" => updated_date = date,
                _ => {}
            }
        }
    }

    let nameservers: Vec<String> = rdap
        .get("nameservers")
        .and_then(|n| n.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|ns| {
                    ns.get("ldhName")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();

    let whois = json!({
        "domain": root_domain,
        "handle": handle,
        "registrationDate": reg_date,
        "expirationDate": exp_date,
        "lastUpdated": updated_date,
        "nameservers": nameservers,
        "protocol": "IETF RDAP (RFC 7483)",
    });

    let domain_info = json!({
        "domain": root_domain,
        "statusCodes": status_list,
        "transferLocked": status_list.iter().any(|s| s.contains("TransferProhibited")),
        "rdapAvailable": rdap.get("ldhName").is_some(),
    });

    (whois, domain_info)
}

fn parse_robots_txt(robots: &Option<String>) -> Value {
    let Some(text) = robots else {
        return json!({
            "present": false,
            "rulesCount": 0,
            "aiCrawlersBlocked": [],
            "preview": [],
        });
    };

    let mut preview = Vec::new();
    let mut ai_blocked = Vec::new();
    let lower = text.to_lowercase();
    for bot in [
        "gptbot",
        "claudebot",
        "ccbot",
        "google-extended",
        "bytespider",
    ] {
        if lower.contains(bot) {
            ai_blocked.push(bot);
        }
    }

    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && preview.len() < 15 {
            preview.push(trimmed.to_string());
        }
    }

    json!({
        "present": true,
        "rulesCount": preview.len(),
        "aiCrawlersMentioned": ai_blocked,
        "preview": preview,
    })
}

fn parse_sitemap_xml(sitemap: &Option<String>, origin: &str) -> Value {
    let Some(xml) = sitemap else {
        return json!({
            "present": false,
            "url": format!("{origin}/sitemap.xml"),
            "urlCount": 0,
            "sampleUrls": [],
        });
    };

    let loc_re = Regex::new(r"(?is)<loc>(.*?)</loc>").unwrap();
    let mut urls = Vec::new();
    for cap in loc_re.captures_iter(xml) {
        if let Some(u) = cap.get(1).map(|m| m.as_str().trim().to_string()) {
            urls.push(u);
        }
    }

    json!({
        "present": !urls.is_empty() || xml.contains("<urlset") || xml.contains("<sitemapindex"),
        "url": format!("{origin}/sitemap.xml"),
        "urlCount": urls.len(),
        "sampleUrls": urls.into_iter().take(12).collect::<Vec<_>>(),
    })
}

fn parse_security_txt(sectxt: &Option<String>) -> Value {
    let Some(text) = sectxt else {
        return json!({
            "present": false,
            "contacts": [],
            "expires": null,
            "policy": null,
        });
    };

    let mut contacts = Vec::new();
    let mut expires = None;
    let mut policy = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Contact:") {
            contacts.push(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("Expires:") {
            expires = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("Policy:") {
            policy = Some(rest.trim().to_string());
        }
    }

    json!({
        "present": !contacts.is_empty() || text.contains("Contact:"),
        "contacts": contacts,
        "expires": expires,
        "policy": policy,
    })
}

fn html_attr(attrs: &str, name: &str) -> Option<String> {
    let pattern = format!(r#"(?i)\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#);
    let re = Regex::new(&pattern).ok()?;
    let caps = re.captures(attrs)?;
    caps.get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(3))
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty())
}

fn action_host(action: &str, origin: &str, page_host: &str) -> Option<String> {
    if action.is_empty() || action.starts_with('#') || action.starts_with('?') {
        return Some(page_host.to_string());
    }
    if action.starts_with("javascript:") || action.starts_with("mailto:") {
        return None;
    }
    let base = reqwest::Url::parse(origin).ok()?;
    let absolute = if action.starts_with("//") {
        reqwest::Url::parse(&format!("{}:{action}", base.scheme())).ok()?
    } else if action.starts_with("http://") || action.starts_with("https://") {
        reqwest::Url::parse(action).ok()?
    } else {
        base.join(action).ok()?
    };
    absolute.host_str().map(|h| h.to_lowercase())
}

fn resolve_same_host(href: &str, origin: &str, host: &str) -> Option<String> {
    let base = reqwest::Url::parse(origin).ok()?;
    let absolute = if href.starts_with("//") {
        reqwest::Url::parse(&format!("{}:{href}", base.scheme())).ok()?
    } else if href.starts_with("http://") || href.starts_with("https://") {
        reqwest::Url::parse(href).ok()?
    } else {
        base.join(href).ok()?
    };
    if absolute.scheme() != "http" && absolute.scheme() != "https" {
        return None;
    }
    let resolved_host = absolute.host_str()?.to_lowercase();
    if resolved_host != host.to_lowercase() || check_url(absolute.as_str()).is_err() {
        return None;
    }
    Some(absolute.to_string())
}

/// Remove active content so the snapshot can be placed in a script-disabled frame.
fn strip_active_html(html: &str) -> String {
    let patterns = [
        r"(?is)<script\b[^>]*>.*?</script>",
        r"(?is)<iframe\b[^>]*>.*?</iframe>",
        r"(?is)<object\b[^>]*>.*?</object>",
        r"(?is)<embed\b[^>]*>",
        r#"(?is)<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*>"#,
        r"(?is)<base\b[^>]*>",
    ];
    let mut out = html.to_string();
    for pattern in patterns {
        if let Ok(re) = Regex::new(pattern) {
            out = re.replace_all(&out, "").into_owned();
        }
    }
    if let Ok(re) = Regex::new(r#"(?i)\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)"#) {
        out = re.replace_all(&out, "").into_owned();
    }
    if let Ok(re) = Regex::new(r"(?i)javascript:") {
        out = re.replace_all(&out, "").into_owned();
    }
    const CAP: usize = 40_000;
    if out.len() > CAP {
        let mut end = CAP;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push_str("\n<!-- truncated by Verdyx -->");
    }
    out
}

fn murmur3_x86_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let (chunks, rem) = data.as_chunks::<4>();
    for chunk in chunks {
        let mut k = u32::from_le_bytes(*chunk);
        k = k.wrapping_mul(C1);
        k = k.rotate_left(15);
        k = k.wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13);
        h = h.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    if !rem.is_empty() {
        let mut k = 0u32;
        if rem.len() >= 3 {
            k ^= (rem[2] as u32) << 16;
        }
        if rem.len() >= 2 {
            k ^= (rem[1] as u32) << 8;
        }
        k ^= rem[0] as u32;
        k = k.wrapping_mul(C1);
        k = k.rotate_left(15);
        k = k.wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

fn mime_base64(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let b64 = STANDARD.encode(bytes);
    let mut mime = String::new();
    for (i, chunk) in b64.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            mime.push('\n');
        }
        mime.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    mime.push('\n');
    mime
}

fn shodan_favicon_hash(bytes: &[u8]) -> i32 {
    murmur3_x86_32(mime_base64(bytes).as_bytes(), 0) as i32
}

fn looks_like_icon(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G'])
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || bytes.starts_with(b"GIF8")
        || bytes.starts_with(&[0x00, 0x00, 0x01, 0x00])
        || bytes.starts_with(&[0x00, 0x00, 0x02, 0x00])
    {
        return true;
    }
    if bytes.len() > 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return true;
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(240)]).to_lowercase();
    head.contains("<svg")
}

async fn favicon_record(href: Option<&str>, origin: &str, host: &str) -> Value {
    let candidate = href.filter(|s| !s.is_empty()).unwrap_or("/favicon.ico");
    let Some(url) = resolve_same_host(candidate, origin, host) else {
        return json!({
            "url": candidate,
            "status": "skipped-off-host",
            "note": "The favicon URL is not on the scanned host, so Verdyx did not fetch it."
        });
    };

    let client = match target_client(Duration::from_secs(4), false) {
        Ok(client) => client,
        Err(_) => {
            return json!({
                "url": url,
                "status": "not-found",
                "note": "Favicon client could not be created."
            });
        }
    };

    let mut current = url.clone();
    for _ in 0..3 {
        let resp = match client.get(&current).send().await {
            Ok(resp) => resp,
            Err(_) => {
                return json!({
                    "url": current,
                    "status": "not-found",
                    "note": "Favicon request failed."
                });
            }
        };
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            match resolve_same_host(loc, origin, host) {
                Some(next) => {
                    current = next;
                    continue;
                }
                None => {
                    return json!({
                        "url": current,
                        "status": "skipped-off-host",
                        "note": "Favicon redirect left the scanned host and was not followed."
                    });
                }
            }
        }
        if !resp.status().is_success() {
            return json!({
                "url": current,
                "status": "not-found",
                "note": "Favicon request did not return a successful response."
            });
        }
        let final_host = resp.url().host_str().unwrap_or("").to_lowercase();
        if final_host != host.to_lowercase() {
            return json!({
                "url": current,
                "status": "skipped-off-host",
                "note": "Favicon response host did not match the scanned host."
            });
        }
        let bytes = match resp.bytes().await {
            Ok(bytes) if !bytes.is_empty() && bytes.len() <= 256 * 1024 => bytes.to_vec(),
            _ => {
                return json!({
                    "url": current,
                    "status": "not-found",
                    "note": "Favicon body was empty or larger than 256 KB."
                });
            }
        };
        if !looks_like_icon(&bytes) {
            return json!({
                "url": current,
                "status": "not-image",
                "note": "Favicon response was not an icon."
            });
        }
        let hash = shodan_favicon_hash(&bytes);
        let digest = hex::encode(Sha256::digest(&bytes));
        return json!({
            "url": current,
            "bytes": bytes.len(),
            "sha256": digest,
            "murmur3": hash,
            "shodanQuery": format!("http.favicon.hash:{hash}"),
            "status": "hashed",
            "note": "Signed MurmurHash3 of the MIME base64 favicon bytes. This matches the Shodan http.favicon.hash construction."
        });
    }

    json!({
        "url": url,
        "status": "not-found",
        "note": "Favicon redirected too many times."
    })
}

#[cfg(test)]
mod dom_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn murmur3_empty_is_zero() {
        assert_eq!(murmur3_x86_32(b"", 0), 0);
    }

    #[test]
    fn strip_removes_scripts_and_handlers() {
        let html = r#"<html><body onclick="alert(1)"><script>alert(1)</script><input type="password"></body></html>"#;
        let clean = strip_active_html(html);
        assert!(!clean.to_lowercase().contains("<script"));
        assert!(!clean.to_lowercase().contains("onclick"));
        assert!(clean.to_lowercase().contains("password"));
    }

    #[test]
    fn dom_inspector_finds_password_form_and_favicon() {
        let html = r#"<html><head><link rel="icon" href="/fav.ico"></head><body>
            <form method="POST" action="https://evil.example/login">
              <input type="text" name="user">
              <input type="password" name="pass">
            </form>
            <script src="https://cdn.example/a.js"></script>
            </body></html>"#;
        let headers = HashMap::new();
        let value = analyze_html_document(html, "bank.test", "https://bank.test", &headers);
        assert_eq!(value["passwordInputCount"].as_u64(), Some(1));
        assert_eq!(value["credentialHarvesting"].as_bool(), Some(true));
        assert_eq!(value["crossOriginFormAction"].as_bool(), Some(true));
        assert_eq!(value["faviconHref"].as_str(), Some("/fav.ico"));
        let preview = value["previewHtml"].as_str().unwrap_or("");
        assert!(preview.contains("password"));
        assert!(!preview.to_lowercase().contains("<script"));
        let scripts = value["externalScripts"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(scripts.len(), 1);
    }

    #[test]
    fn private_and_internal_targets_are_refused() {
        for target in [
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://100.64.0.1/",
            "localhost:8080",
            "http://db.internal/",
            "http://user:pass@example.com/",
            "ftp://example.com/",
        ] {
            assert!(
                normalize_target_url(target).is_err(),
                "{target} should be refused"
            );
        }
        let (url, host, origin) = normalize_target_url("Example.com/path").unwrap();
        assert_eq!(url.as_str(), "https://example.com/path");
        assert_eq!(host, "example.com");
        assert_eq!(origin, "https://example.com");
    }

    #[tokio::test]
    async fn a_redirect_to_a_private_address_is_not_followed() {
        let client = target_client(Duration::from_secs(2), false).unwrap();
        let hops = trace_redirects(&client, "http://169.254.169.254/latest/meta-data/").await;
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0]["statusCode"], 0);
        assert!(hops[0]["error"]
            .as_str()
            .unwrap()
            .starts_with("Not followed"));
    }

    #[test]
    fn no_certificate_is_invented_when_the_logs_have_none() {
        let enumeration = crate::handlers::web_recon::Enumeration {
            source: "Certificate Transparency (Cert Spotter)",
            available: false,
            error: Some("timed out".into()),
            subdomains: vec![],
            total: 0,
            certs: vec![],
        };
        let cert = ssl_certificate(&enumeration, "example.com");
        assert_eq!(cert["available"], false);
        assert!(cert.get("issuer").is_none());
        assert!(cert["note"]
            .as_str()
            .unwrap()
            .contains("couldn't be reached"));
    }

    #[test]
    fn tech_stack_markers_ignore_ordinary_words() {
        let html = "<html><body><p>We react quickly. Bootstrap your startup. Tailwind ahead. Cloudflare outage news.</p></body></html>";
        let value = analyze_html_document(html, "news.test", "https://news.test", &HashMap::new());
        assert_eq!(value["techStack"]["count"], 0);
        let html = r#"<div id="__next"></div><script src="/_next/static/chunks/main.js"></script><script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>"#;
        let value = analyze_html_document(html, "app.test", "https://app.test", &HashMap::new());
        let names: Vec<&str> = value["techStack"]["technologies"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"Next.js"));
        assert!(names.contains(&"jQuery"));
    }

    #[test]
    fn favicon_off_host_is_not_resolved() {
        assert!(resolve_same_host(
            "https://cdn.example/fav.ico",
            "https://bank.test",
            "bank.test"
        )
        .is_none());
        assert_eq!(
            resolve_same_host("/fav.ico", "https://bank.test", "bank.test").as_deref(),
            Some("https://bank.test/fav.ico")
        );
    }
}
