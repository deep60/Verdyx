//! Checks a findings scan runs beyond recon. See `docs/design/coverage.md`.
//!
//! - **Email spoofing**, for every scan: the domain's SPF and DMARC records,
//!   read over public DNS. Nothing is sent to the site.
//! - **Exposed files**, only for domains the owner has verified: whether
//!   `/.git/HEAD` or `/.env` can be downloaded from the scanned host. These are
//!   two GETs, but they look for things the owner wouldn't want read, so they
//!   wait for proof of ownership.
//!
//! The served TLS certificate is checked in `tls.rs`; [`add_checks`] runs it
//! alongside these.
//!
//! Both add a section to the recon report (`email`, `files`) with
//! `available` and `issues`, so findings and scan history treat them like the
//! other checks: a check that couldn't run is never read as "clean".

use serde_json::{json, Value};

use super::web_recon::{fetch_proof_file, lookup_txt, Recheck};

// ─── Email spoofing ───────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub struct Issue {
    /// Stable within a domain or host: part of the finding's fingerprint.
    pub id: String,
    pub severity: &'static str,
    pub title: String,
    pub detail: String,
}

fn records<'a>(txt: &'a [String], prefix: &str) -> Vec<&'a str> {
    txt.iter()
        .map(|s| s.trim())
        .filter(|s| {
            s.get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        })
        .collect()
}

/// A DMARC tag's value (`p`, `sp`, …), lowercased.
fn dmarc_tag(record: &str, tag: &str) -> Option<String> {
    record.split(';').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case(tag)
            .then(|| v.trim().to_ascii_lowercase())
    })
}

/// The SPF record's `all` mechanism, e.g. `-all`, `~all`, `+all`.
fn spf_all(record: &str) -> Option<String> {
    record
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .find(|t| t.trim_start_matches(['+', '-', '~', '?']) == "all")
}

/// What's wrong with a domain's email records. `root_txt` are the TXT
/// records at the domain, `dmarc_txt` those at `_dmarc.<domain>`.
pub fn email_issues(root: &str, root_txt: &[String], dmarc_txt: &[String]) -> Vec<Issue> {
    let mut out = Vec::new();
    let dmarc = records(dmarc_txt, "v=DMARC1");
    match dmarc.as_slice() {
        [] => out.push(Issue {
            id: "dmarc-missing".into(),
            severity: "medium",
            title: format!("No DMARC record for {root}"),
            detail: format!(
                "_dmarc.{root} has no DMARC record, so nothing tells mail servers to reject email that pretends to come from @{root}."
            ),
        }),
        [one] => match dmarc_tag(one, "p").as_deref() {
            Some("reject") | Some("quarantine") => {}
            Some("none") => out.push(Issue {
                id: "dmarc-none".into(),
                severity: "low",
                title: format!("DMARC for {root} only monitors (p=none)"),
                detail: format!(
                    "The DMARC policy is p=none, so email that fails the checks is still delivered. Record: {one}"
                ),
            }),
            _ => out.push(Issue {
                id: "dmarc-invalid".into(),
                severity: "medium",
                title: format!("DMARC record for {root} has no valid policy"),
                detail: format!("The record has no p=reject, quarantine or none, so mail servers ignore it. Record: {one}"),
            }),
        },
        _ => out.push(Issue {
            id: "dmarc-invalid".into(),
            severity: "medium",
            title: format!("Several DMARC records for {root}"),
            detail: format!(
                "_dmarc.{root} has {} DMARC records. Mail servers ignore DMARC when there's more than one.",
                dmarc.len()
            ),
        }),
    }
    let spf = records(root_txt, "v=spf1");
    match spf.as_slice() {
        [] => out.push(Issue {
            id: "spf-missing".into(),
            severity: "low",
            title: format!("No SPF record for {root}"),
            detail: format!("{root} doesn't say which servers may send its email."),
        }),
        [one] => {
            let all = spf_all(one);
            if matches!(all.as_deref(), Some("all") | Some("+all")) {
                out.push(Issue {
                    id: "spf-allow-all".into(),
                    severity: "high",
                    title: format!("SPF for {root} allows any server"),
                    detail: format!("The SPF record ends in +all, so every server on the internet passes SPF for {root}. Record: {one}"),
                });
            }
        }
        _ => out.push(Issue {
            id: "spf-multiple".into(),
            severity: "low",
            title: format!("Several SPF records for {root}"),
            detail: format!(
                "{root} has {} SPF records. Mail servers treat that as an SPF error, so SPF doesn't protect it.",
                spf.len()
            ),
        }),
    }
    out
}

pub(crate) fn issues_json(issues: &[Issue]) -> Vec<Value> {
    issues
        .iter()
        .map(
            |i| json!({ "id": i.id, "severity": i.severity, "title": i.title, "detail": i.detail }),
        )
        .collect()
}

/// The `email` section of a report.
pub async fn email_section(root: &str) -> Value {
    let dmarc_name = format!("_dmarc.{root}");
    let (at_root, at_dmarc) = tokio::join!(lookup_txt(root), lookup_txt(&dmarc_name));
    match (at_root, at_dmarc) {
        (Ok(root_txt), Ok(dmarc_txt)) => {
            let issues = email_issues(root, &root_txt, &dmarc_txt);
            json!({
                "available": true,
                "spf": records(&root_txt, "v=spf1"),
                "dmarc": records(&dmarc_txt, "v=DMARC1"),
                "issues": issues_json(&issues),
            })
        }
        (Err(e), _) | (_, Err(e)) => json!({ "available": false, "error": e }),
    }
}

// ─── Exposed files ────────────────────────────────────────────────────────

/// The files checked, and what each is.
pub const FILES: [(&str, &str); 2] = [("/.git/HEAD", "git"), ("/.env", "env")];

fn looks_like_html(body: &str) -> bool {
    let head = body
        .trim_start()
        .chars()
        .take(200)
        .collect::<String>()
        .to_ascii_lowercase();
    head.starts_with("<!doctype") || head.starts_with("<html") || head.contains("<head")
}

/// A real `.git/HEAD`: a ref, or a bare commit hash.
pub fn git_head_exposed(body: &str) -> bool {
    let t = body.trim();
    t.starts_with("ref: refs/") || (t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit()))
}

/// The variable names in a real `.env`, or `None` if it isn't one. Values
/// are never kept.
pub fn env_names(body: &str) -> Option<Vec<String>> {
    if looks_like_html(body) {
        return None;
    }
    let names: Vec<String> = body
        .lines()
        .filter_map(|l| {
            let l = l.trim().trim_start_matches("export ");
            let (k, _) = l.split_once('=')?;
            let ok = (2..=64).contains(&k.len())
                && k.starts_with(|c: char| c.is_ascii_uppercase())
                && k.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            ok.then(|| k.to_string())
        })
        .collect();
    (names.len() >= 2).then_some(names)
}

/// What one file's response shows. `None` when it isn't exposed.
pub fn file_issue(host: &str, path: &str, status: u16, body: &str) -> Option<Issue> {
    if status != 200 {
        return None;
    }
    match path {
        "/.git/HEAD" if git_head_exposed(body) => Some(Issue {
            id: path.into(),
            severity: "high",
            title: format!("Git repository exposed on {host}"),
            detail: format!(
                "https://{host}/.git/HEAD can be downloaded, so the site's source code and its history usually can be too."
            ),
        }),
        "/.env" => env_names(body).map(|names| {
            let shown: Vec<&str> = names.iter().take(8).map(String::as_str).collect();
            Issue {
                id: path.into(),
                severity: "critical",
                title: format!(".env file exposed on {host}"),
                detail: format!(
                    "https://{host}/.env can be downloaded. It sets {} variables, including {}. Their values weren't kept.",
                    names.len(),
                    shown.join(", ")
                ),
            }
        }),
        _ => None,
    }
}

/// The `files` section of a report. Runs only when `verified`.
pub async fn files_section(host: &str, verified: bool) -> Value {
    if !verified {
        return json!({
            "available": false,
            "skipped": true,
            "error": "Exposed files are only checked on domains you've verified in Assets.",
        });
    }
    let mut issues = Vec::new();
    let mut checked = Vec::new();
    for (path, _) in FILES {
        match fetch_proof_file(host, path).await {
            Ok((status, body)) => {
                checked.push(json!({ "path": path, "status": status }));
                issues.extend(file_issue(host, path, status, &body));
            }
            Err(e) => {
                return json!({ "available": false, "error": format!("{path}: {e}") });
            }
        }
    }
    json!({ "available": true, "host": host, "checked": checked, "issues": issues_json(&issues) })
}

/// Adds the `email`, `files` and `tls` sections to a recon report.
pub async fn add_checks(report: &mut Value, verified: bool) {
    let root = report["rootDomain"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let host = report["host"].as_str().unwrap_or_default().to_string();
    let (email, files, tls) = tokio::join!(
        email_section(&root),
        files_section(&host, verified),
        super::tls::tls_section(&host)
    );
    report["email"] = email;
    report["files"] = files;
    report["tls"] = tls;
}

// ─── Retests ──────────────────────────────────────────────────────────────

/// The decision for a retest, from a fresh section.
pub fn recheck_from(section: &Value, issue: &str) -> Recheck {
    if section["available"] != json!(true) {
        return Recheck::Inconclusive(
            section["error"]
                .as_str()
                .unwrap_or("The check couldn't run.")
                .to_string(),
        );
    }
    let found = section["issues"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["id"] == issue);
    match found {
        Some(i) => Recheck::Present(json!({ "detail": i["detail"] })),
        None => {
            let mut seen = json!({ "detail": "Not found any more." });
            for k in ["spf", "dmarc", "checked", "certificate"] {
                if !section[k].is_null() {
                    seen[k] = section[k].clone();
                }
            }
            Recheck::Absent(seen)
        }
    }
}

pub async fn recheck_email(root: &str, issue: &str) -> Recheck {
    recheck_from(&email_section(root).await, issue)
}

pub async fn recheck_file(host: &str, path: &str) -> Recheck {
    match fetch_proof_file(host, path).await {
        Err(e) => Recheck::Inconclusive(format!("The file couldn't be fetched: {e}")),
        Ok((status, body)) => match file_issue(host, path, status, &body) {
            Some(i) => Recheck::Present(json!({ "detail": i.detail, "status": status })),
            None => Recheck::Absent(json!({
                "detail": format!("https://{host}{path} answered {status} and isn't exposed."),
                "status": status,
            })),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn ids(v: &[Issue]) -> Vec<&str> {
        v.iter().map(|i| i.id.as_str()).collect()
    }

    #[test]
    fn a_well_protected_domain_has_no_email_issues() {
        let i = email_issues(
            "example.com",
            &s(&[
                "google-site-verification=x",
                "v=spf1 include:_spf.google.com -all",
            ]),
            &s(&["v=DMARC1; p=reject; rua=mailto:d@example.com"]),
        );
        assert!(i.is_empty(), "{i:?}");
        // Quarantine and softfail are fine too.
        let i = email_issues(
            "example.com",
            &s(&["v=spf1 mx ~all"]),
            &s(&["V=DMARC1;P=Quarantine"]),
        );
        assert!(i.is_empty(), "{i:?}");
    }

    #[test]
    fn missing_and_weak_records() {
        let i = email_issues("example.com", &[], &[]);
        assert_eq!(ids(&i), vec!["dmarc-missing", "spf-missing"]);
        assert_eq!(i[0].severity, "medium");
        assert_eq!(i[1].severity, "low");

        let i = email_issues(
            "example.com",
            &s(&["v=spf1 +all"]),
            &s(&["v=DMARC1; p=none"]),
        );
        assert_eq!(ids(&i), vec!["dmarc-none", "spf-allow-all"]);
        assert_eq!(i[1].severity, "high");

        // A bare "all" means +all.
        let i = email_issues(
            "example.com",
            &s(&["v=spf1 a all"]),
            &s(&["v=DMARC1; p=reject"]),
        );
        assert_eq!(ids(&i), vec!["spf-allow-all"]);
    }

    #[test]
    fn duplicate_or_broken_records() {
        let i = email_issues(
            "example.com",
            &s(&["v=spf1 -all", "v=spf1 mx -all"]),
            &s(&["v=DMARC1; p=reject", "v=DMARC1; p=none"]),
        );
        assert_eq!(ids(&i), vec!["dmarc-invalid", "spf-multiple"]);
        let i = email_issues(
            "example.com",
            &s(&["v=spf1 -all"]),
            &s(&["v=DMARC1; rua=x"]),
        );
        assert_eq!(ids(&i), vec!["dmarc-invalid"]);
    }

    #[test]
    fn only_a_real_git_head_counts() {
        assert!(git_head_exposed("ref: refs/heads/main\n"));
        assert!(git_head_exposed("3f786850e387550fdab836ed7e6dc881de23001b"));
        assert!(!git_head_exposed("<!doctype html><title>Not found</title>"));
        assert!(!git_head_exposed(""));
        assert!(file_issue("example.com", "/.git/HEAD", 200, "ref: refs/heads/main").is_some());
        // A 404 page that happens to say the right thing still isn't exposed.
        assert!(file_issue("example.com", "/.git/HEAD", 404, "ref: refs/heads/main").is_none());
    }

    #[test]
    fn only_a_real_env_counts_and_values_are_never_kept() {
        let body = "# app\nAPP_KEY=base64:secretvalue\nDB_PASSWORD=hunter2\nexport STRIPE_SECRET=sk_live_x\n";
        let i = file_issue("example.com", "/.env", 200, body).expect("exposed");
        assert_eq!(i.severity, "critical");
        assert!(i
            .detail
            .contains("3 variables, including APP_KEY, DB_PASSWORD, STRIPE_SECRET"));
        for secret in ["secretvalue", "hunter2", "sk_live_x"] {
            assert!(!i.detail.contains(secret));
        }
        // A soft 404, a page or one stray line isn't a .env.
        assert!(env_names("<!DOCTYPE html><html><body>A=1\nB=2</body></html>").is_none());
        assert!(env_names("Welcome!\nPATH=/").is_none());
        assert!(env_names("lower=1\nmixed_Case=2").is_none());
    }

    #[test]
    fn retests_follow_the_fresh_section() {
        let gone = json!({ "available": true, "issues": [], "spf": ["v=spf1 -all"] });
        assert!(matches!(
            recheck_from(&gone, "spf-missing"),
            Recheck::Absent(_)
        ));
        let still =
            json!({ "available": true, "issues": [{ "id": "spf-missing", "detail": "x" }] });
        assert!(matches!(
            recheck_from(&still, "spf-missing"),
            Recheck::Present(_)
        ));
        let failed = json!({ "available": false, "error": "DNS didn't answer" });
        assert_eq!(
            recheck_from(&failed, "spf-missing"),
            Recheck::Inconclusive("DNS didn't answer".into())
        );
    }

    /// Reads real DNS: `cargo test -- --ignored live_email_check`.
    #[tokio::test]
    #[ignore]
    async fn live_email_check() {
        for domain in ["google.com", "github.com", "example.com"] {
            let v = email_section(domain).await;
            println!("{domain}: {v}");
            assert_eq!(v["available"], json!(true), "{domain}");
        }
    }
}
