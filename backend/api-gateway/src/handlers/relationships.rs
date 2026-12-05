//! Asset relationships: what a domain is made of, as findings scans see it.
//! See `docs/design/asset-relationships.md`.
//!
//! Every findings scan ([`crate::handlers::findings::run_scan`]) already
//! learns a domain's subdomains, where each points, the providers that host
//! them, the hosts its page loads scripts from, who sends its mail, the CA
//! behind its certificate and the software versions it shows. [`extract`]
//! turns a scan's report into entities and relationships; [`record`] keeps
//! them per owner, so the map survives the scan.
//!
//! - `GET /assets/map?domain=&teamId=`: one domain's entities and
//!   relationships.
//! - `GET /assets/dependents?entity=&teamId=`: what depends on an entity,
//!   across the owner's domains (blast radius).
//!
//! A check that didn't complete never ends anything: a relationship ends
//! only when a complete run of the check that saw it no longer does.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::organization::member_role;
use crate::middleware::auth::Claims;
use crate::AppState;

/// At most this many relationships are written per scan. A scan that would
/// write more ends nothing, since what it left out wasn't really unseen.
pub const MAX_EDGES: usize = 2000;
/// Ended relationships stay on the map this long.
const ENDED_SHOWN_DAYS: i32 = 30;
const MAP_LIMIT: i64 = 5000;
const DEPENDENTS_LIMIT: i64 = 2000;

/// Relationship types whose target is a third party worth an alert when
/// it's new.
const THIRD_PARTY_TYPES: &[&str] = &["hosted_on", "loads_script_from", "sends_mail_via"];

// ─── Entities and relationships ───────────────────────────────────────────

/// One thing: a domain, host, IP address, provider, outside host, CA or
/// piece of software. Its identity is `(kind, name)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entity {
    pub kind: &'static str,
    pub name: String,
    pub label: String,
}

impl Entity {
    fn new(kind: &'static str, name: &str, label: &str) -> Self {
        Entity {
            kind,
            name: name.to_string(),
            label: label.to_string(),
        }
    }

    fn named(kind: &'static str, name: &str) -> Self {
        Entity::new(kind, name, name)
    }

    fn id(&self) -> (&'static str, &str) {
        (self.kind, self.name.as_str())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Edge {
    pub source: Entity,
    pub rel: &'static str,
    pub target: Entity,
    pub confidence: &'static str,
    /// The check that saw it.
    pub check: &'static str,
    pub evidence: Value,
}

/// What one scan's report says about a domain.
#[derive(Debug, Default)]
pub struct Extracted {
    pub root: String,
    pub edges: Vec<Edge>,
    /// `(check, source)`: that check ran completely for that source, so its
    /// relationships from the source that weren't seen have ended.
    pub covered: Vec<(&'static str, Entity)>,
    /// More than [`MAX_EDGES`]; the rest were left out.
    pub truncated: bool,
}

// ─── Providers ────────────────────────────────────────────────────────────

struct Provider {
    id: &'static str,
    name: &'static str,
    /// CNAME targets under these domains are hosted by the provider.
    cname: &'static [&'static str],
    /// SPF includes under these domains send mail through the provider.
    spf: &'static [&'static str],
}

/// Well-known providers, by CNAME suffix and SPF include. More specific
/// suffixes come first (CloudFront before AWS).
const PROVIDERS: &[Provider] = &[
    Provider {
        id: "aws-cloudfront",
        name: "AWS CloudFront",
        cname: &["cloudfront.net"],
        spf: &[],
    },
    Provider {
        id: "aws-elastic-beanstalk",
        name: "AWS Elastic Beanstalk",
        cname: &["elasticbeanstalk.com"],
        spf: &[],
    },
    Provider {
        id: "amazon-ses",
        name: "Amazon SES",
        cname: &[],
        spf: &["amazonses.com"],
    },
    Provider {
        id: "aws",
        name: "Amazon Web Services",
        cname: &["amazonaws.com", "awsglobalaccelerator.com"],
        spf: &[],
    },
    Provider {
        id: "heroku",
        name: "Heroku",
        cname: &["herokuapp.com", "herokudns.com", "herokussl.com"],
        spf: &[],
    },
    Provider {
        id: "github-pages",
        name: "GitHub Pages",
        cname: &["github.io"],
        spf: &[],
    },
    Provider {
        id: "netlify",
        name: "Netlify",
        cname: &["netlify.app", "netlify.com", "netlifyglobalcdn.com"],
        spf: &[],
    },
    Provider {
        id: "vercel",
        name: "Vercel",
        cname: &["vercel.app", "vercel-dns.com", "now.sh"],
        spf: &[],
    },
    Provider {
        id: "cloudflare",
        name: "Cloudflare",
        cname: &["cdn.cloudflare.net", "pages.dev", "workers.dev"],
        spf: &[],
    },
    Provider {
        id: "fastly",
        name: "Fastly",
        cname: &["fastly.net", "fastlylb.net", "fastly-edge.com"],
        spf: &[],
    },
    Provider {
        id: "akamai",
        name: "Akamai",
        cname: &[
            "akamaiedge.net",
            "edgekey.net",
            "edgesuite.net",
            "akamaized.net",
            "akamai.net",
        ],
        spf: &[],
    },
    Provider {
        id: "azure",
        name: "Microsoft Azure",
        cname: &[
            "azurewebsites.net",
            "cloudapp.net",
            "cloudapp.azure.com",
            "azureedge.net",
            "azurefd.net",
            "trafficmanager.net",
            "blob.core.windows.net",
            "azurestaticapps.net",
        ],
        spf: &[],
    },
    Provider {
        id: "microsoft-365",
        name: "Microsoft 365",
        cname: &[],
        spf: &["spf.protection.outlook.com"],
    },
    Provider {
        id: "firebase",
        name: "Firebase Hosting",
        cname: &["web.app", "firebaseapp.com"],
        spf: &[],
    },
    Provider {
        id: "google-cloud",
        name: "Google Cloud",
        cname: &[
            "appspot.com",
            "run.app",
            "ghs.googlehosted.com",
            "c.storage.googleapis.com",
        ],
        spf: &[],
    },
    Provider {
        id: "google-workspace",
        name: "Google Workspace",
        cname: &[],
        spf: &["_spf.google.com", "google.com"],
    },
    Provider {
        id: "shopify",
        name: "Shopify",
        cname: &["myshopify.com"],
        spf: &["shops.shopify.com"],
    },
    Provider {
        id: "wordpress-com",
        name: "WordPress.com",
        cname: &["wordpress.com", "wpcomstaging.com"],
        spf: &[],
    },
    Provider {
        id: "wp-engine",
        name: "WP Engine",
        cname: &["wpengine.com", "wpenginepowered.com", "wpeproxy.com"],
        spf: &[],
    },
    Provider {
        id: "squarespace",
        name: "Squarespace",
        cname: &["squarespace.com"],
        spf: &[],
    },
    Provider {
        id: "wix",
        name: "Wix",
        cname: &["wixdns.net"],
        spf: &[],
    },
    Provider {
        id: "webflow",
        name: "Webflow",
        cname: &["webflow.com", "webflow.io"],
        spf: &[],
    },
    Provider {
        id: "ghost",
        name: "Ghost",
        cname: &["ghost.io"],
        spf: &[],
    },
    Provider {
        id: "bitbucket",
        name: "Bitbucket",
        cname: &["bitbucket.io"],
        spf: &[],
    },
    Provider {
        id: "surge",
        name: "Surge.sh",
        cname: &["surge.sh"],
        spf: &[],
    },
    Provider {
        id: "pantheon",
        name: "Pantheon",
        cname: &["pantheonsite.io"],
        spf: &[],
    },
    Provider {
        id: "help-scout",
        name: "Help Scout",
        cname: &["helpscoutdocs.com"],
        spf: &["helpscoutemail.com"],
    },
    Provider {
        id: "tumblr",
        name: "Tumblr",
        cname: &["domains.tumblr.com"],
        spf: &[],
    },
    Provider {
        id: "ngrok",
        name: "ngrok",
        cname: &["ngrok.io", "ngrok-free.app", "ngrok.app"],
        spf: &[],
    },
    Provider {
        id: "fly",
        name: "Fly.io",
        cname: &["fly.dev"],
        spf: &[],
    },
    Provider {
        id: "render",
        name: "Render",
        cname: &["onrender.com"],
        spf: &[],
    },
    Provider {
        id: "digitalocean",
        name: "DigitalOcean",
        cname: &["ondigitalocean.app", "digitaloceanspaces.com"],
        spf: &[],
    },
    Provider {
        id: "zendesk",
        name: "Zendesk",
        cname: &["zendesk.com"],
        spf: &["mail.zendesk.com"],
    },
    Provider {
        id: "hubspot",
        name: "HubSpot",
        cname: &["hubspot.net", "hs-sites.com"],
        spf: &["hubspotemail.net"],
    },
    Provider {
        id: "statuspage",
        name: "Atlassian Statuspage",
        cname: &["stspg-customer.com"],
        spf: &[],
    },
    Provider {
        id: "readme",
        name: "ReadMe",
        cname: &["readme.io"],
        spf: &[],
    },
    Provider {
        id: "gitbook",
        name: "GitBook",
        cname: &["gitbook.io"],
        spf: &[],
    },
    Provider {
        id: "unbounce",
        name: "Unbounce",
        cname: &["unbouncepages.com"],
        spf: &[],
    },
    Provider {
        id: "sendgrid",
        name: "SendGrid",
        cname: &["sendgrid.net"],
        spf: &["sendgrid.net"],
    },
    Provider {
        id: "mailgun",
        name: "Mailgun",
        cname: &["mailgun.org"],
        spf: &["mailgun.org"],
    },
    Provider {
        id: "mailchimp",
        name: "Mailchimp",
        cname: &[],
        spf: &["servers.mcsv.net", "spf.mandrillapp.com"],
    },
    Provider {
        id: "postmark",
        name: "Postmark",
        cname: &[],
        spf: &["spf.mtasv.net"],
    },
    Provider {
        id: "sparkpost",
        name: "SparkPost",
        cname: &[],
        spf: &["sparkpostmail.com"],
    },
    Provider {
        id: "brevo",
        name: "Brevo",
        cname: &[],
        spf: &["spf.sendinblue.com", "spf.brevo.com"],
    },
    Provider {
        id: "salesforce",
        name: "Salesforce",
        cname: &[],
        spf: &["_spf.salesforce.com"],
    },
    Provider {
        id: "freshdesk",
        name: "Freshdesk",
        cname: &[],
        spf: &["email.freshdesk.com"],
    },
    Provider {
        id: "zoho",
        name: "Zoho Mail",
        cname: &[],
        spf: &["zoho.com", "zoho.eu", "zoho.in"],
    },
    Provider {
        id: "proton",
        name: "Proton Mail",
        cname: &[],
        spf: &["_spf.protonmail.ch"],
    },
    Provider {
        id: "fastmail",
        name: "Fastmail",
        cname: &[],
        spf: &["spf.messagingengine.com"],
    },
];

/// `name` is `suffix` or under it.
fn under(name: &str, suffix: &str) -> bool {
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
}

fn provider_for(
    name: &str,
    pick: fn(&Provider) -> &'static [&'static str],
) -> Option<&'static Provider> {
    PROVIDERS
        .iter()
        .find(|p| pick(p).iter().any(|s| under(name, s)))
}

fn provider_entity(p: &Provider) -> Entity {
    Entity::new("provider", p.id, p.name)
}

// ─── Extraction (pure) ────────────────────────────────────────────────────

fn clean_host(s: &str) -> Option<String> {
    let h = s.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*'));
    ok.then_some(h)
}

/// A host in the root domain is a `host`; anything else an `external_host`.
fn host_or_external(name: &str, root: &str) -> Entity {
    if under(name, root) {
        Entity::named("host", name)
    } else {
        Entity::named("external_host", name)
    }
}

/// The domains a set of SPF records includes (`include:` and `redirect=`).
/// Macros (`%{d}`) and anything that isn't a plain name are skipped.
pub fn spf_includes(records: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for r in records {
        for term in r.split_whitespace() {
            let term = term.trim_start_matches(['+', '-', '~', '?']);
            let lower = term.to_ascii_lowercase();
            let rest = lower
                .strip_prefix("include:")
                .or_else(|| lower.strip_prefix("redirect="));
            if let Some(d) = rest.and_then(clean_host) {
                if !d.contains('*') && !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    out
}

fn host_of_url(s: &str) -> Option<String> {
    url::Url::parse(s)
        .ok()
        .and_then(|u| u.host_str().and_then(clean_host))
}

fn strs(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}

/// Entities and relationships from a findings scan's report.
pub fn extract(report: &Value) -> Extracted {
    let Some(root) = report["rootDomain"].as_str().and_then(clean_host) else {
        return Extracted::default();
    };
    let domain = Entity::named("domain", &root);
    let mut edges: Vec<Edge> = Vec::new();
    let mut covered: Vec<(&'static str, Entity)> = Vec::new();
    let mut edge = |source: &Entity, rel, target: Entity, confidence, check, evidence| {
        edges.push(Edge {
            source: source.clone(),
            rel,
            target,
            confidence,
            check,
            evidence,
        })
    };

    // Subdomains (certificate logs) and what each resolves to (DNS).
    let subs = &report["subdomains"];
    if subs["available"] == json!(true) && subs["truncated"] != json!(true) {
        covered.push(("subdomains", domain.clone()));
    }
    for item in subs["items"].as_array().into_iter().flatten() {
        let Some(name) = item["name"].as_str().and_then(clean_host) else {
            continue;
        };
        if !under(&name, &root) || name.contains('*') {
            continue;
        }
        let host = Entity::named("host", &name);
        if name != root {
            edge(
                &domain,
                "has_subdomain",
                host.clone(),
                "high",
                "subdomains",
                json!({}),
            );
        }
        // Only a definite DNS answer says what a name points at.
        let status = item["status"].as_str().unwrap_or_default();
        if !matches!(status, "live" | "no-address" | "nxdomain") {
            continue;
        }
        covered.push(("dns", host.clone()));
        for ip in strs(&item["ips"]) {
            if let Ok(addr) = ip.parse::<IpAddr>() {
                let a = addr.to_string();
                edge(
                    &host,
                    "resolves_to",
                    Entity::named("ip", &a),
                    "high",
                    "dns",
                    json!({}),
                );
            }
        }
        if let Some(cname) = item["cname"].as_str().and_then(clean_host) {
            let target = host_or_external(&cname, &root);
            edge(
                &host,
                "aliases",
                target,
                "high",
                "dns",
                json!({ "cname": cname }),
            );
            if let Some(p) = provider_for(&cname, |p| p.cname) {
                edge(
                    &host,
                    "hosted_on",
                    provider_entity(p),
                    "high",
                    "dns",
                    json!({ "cname": cname }),
                );
            }
        }
    }

    // Where the page loads scripts from.
    let js = &report["javascript"];
    let page = js["pageUrl"]
        .as_str()
        .and_then(host_of_url)
        .or_else(|| report["host"].as_str().and_then(clean_host));
    if let (true, Some(page)) = (js["available"] == json!(true), page) {
        let host = Entity::named("host", &page);
        covered.push(("javascript", host.clone()));
        for h in strs(&js["scriptHosts"]).filter_map(clean_host) {
            if h != page {
                let target = host_or_external(&h, &root);
                edge(
                    &host,
                    "loads_script_from",
                    target,
                    "high",
                    "javascript",
                    json!({}),
                );
            }
        }
    }

    // Who sends the domain's mail, from its SPF record.
    let email = &report["email"];
    if email["available"] == json!(true) {
        covered.push(("email", domain.clone()));
        let records: Vec<&str> = strs(&email["spf"]).collect();
        for include in spf_includes(&records) {
            let (target, confidence) = match provider_for(&include, |p| p.spf) {
                Some(p) => (provider_entity(p), "high"),
                None => (Entity::named("external_host", &include), "medium"),
            };
            edge(
                &domain,
                "sends_mail_via",
                target,
                confidence,
                "email",
                json!({ "include": include }),
            );
        }
    }

    // Who issued the certificate.
    let tls = &report["tls"];
    if let (true, Some(h)) = (
        tls["available"] == json!(true),
        tls["host"].as_str().and_then(clean_host),
    ) {
        let host = Entity::named("host", &h);
        covered.push(("tls", host.clone()));
        // The CA is its organization; the issuer's own name is often just
        // an intermediate's ("WE1", "R11").
        let cert = &tls["certificate"];
        if let Some(issuer) = [&cert["issuerOrganization"], &cert["issuer"]]
            .into_iter()
            .filter_map(|v| v.as_str().map(str::trim))
            .find(|s| !s.is_empty())
        {
            let ca = Entity::new("ca", &issuer.to_lowercase(), issuer);
            let evidence = json!({ "issuer": cert["issuer"], "notAfter": cert["notAfter"] });
            edge(&host, "certificate_from", ca, "high", "tls", evidence);
        }
    }

    // Software the page shows, from the CVE check's detection. Detection
    // happened even when a vulnerability lookup failed.
    let cve = &report["cve"];
    if let (Some(h), true) = (
        cve["host"].as_str().and_then(clean_host),
        cve["components"].is_array(),
    ) {
        let host = Entity::named("host", &h);
        covered.push(("cve", host.clone()));
        let components = cve["components"].as_array().into_iter().flatten();
        let unversioned = cve["unversioned"].as_array().into_iter().flatten();
        for c in components.chain(unversioned) {
            let (Some(id), Some(name)) = (c["key"].as_str(), c["name"].as_str()) else {
                continue;
            };
            let seen: String = c["seen"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            let evidence = json!({ "version": c["version"], "seen": seen });
            edge(
                &host,
                "runs",
                Entity::new("software", id, name),
                "medium",
                "cve",
                evidence,
            );
        }
    }

    // One relationship per (source, type, target), the first seen.
    let mut seen = HashSet::new();
    edges.retain(|e| {
        seen.insert((
            e.source.kind,
            e.source.name.clone(),
            e.rel,
            e.target.kind,
            e.target.name.clone(),
        ))
    });
    let truncated = edges.len() > MAX_EDGES;
    edges.truncate(MAX_EDGES);
    Extracted {
        root,
        edges,
        covered,
        truncated,
    }
}

/// The third parties among a scan's relationships that this root domain
/// never had before. A check with no earlier relationships here is a
/// baseline, so nothing it sees for the first time counts as new.
pub fn new_third_parties(
    edges: &[Edge],
    checks_before: &HashSet<String>,
    targets_before: &HashSet<(String, String)>,
) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut listed = HashSet::new();
    for e in edges {
        // The domain's own hosts aren't third parties.
        let outside = matches!(e.target.kind, "provider" | "external_host");
        if !outside || !THIRD_PARTY_TYPES.contains(&e.rel) || !checks_before.contains(e.check) {
            continue;
        }
        let id = (e.target.kind.to_string(), e.target.name.clone());
        if targets_before.contains(&id) || !listed.insert(id) {
            continue;
        }
        out.push(json!({
            "kind": e.target.kind,
            "name": e.target.name,
            "label": e.target.label,
            "type": e.rel,
            "via": e.source.name,
        }));
    }
    out
}

// ─── Recording ────────────────────────────────────────────────────────────

#[derive(Debug, Default)]
pub struct Recorded {
    pub relationships: usize,
    pub ended: u64,
    pub new_third_parties: Vec<Value>,
}

/// Keeps a scan's entities and relationships for `owner`, ends what
/// complete checks no longer see, and says which third parties are new.
pub async fn record(
    pool: &sqlx::PgPool,
    owner: Uuid,
    team: Option<Uuid>,
    scan_id: Uuid,
    ex: &Extracted,
) -> Result<Recorded, sqlx::Error> {
    if ex.root.is_empty() {
        return Ok(Recorded::default());
    }
    // Every entity once.
    let mut entities: BTreeMap<(&'static str, &str), &str> = BTreeMap::new();
    for e in &ex.edges {
        entities.insert(e.source.id(), &e.source.label);
        entities.insert(e.target.id(), &e.target.label);
    }
    for (_, e) in &ex.covered {
        entities.entry(e.id()).or_insert(&e.label);
    }

    let mut tx = pool.begin().await?;
    let mut ids: HashMap<(String, String), Uuid> = HashMap::new();
    if !entities.is_empty() {
        let new_ids: Vec<Uuid> = entities.keys().map(|_| Uuid::new_v4()).collect();
        let kinds: Vec<&str> = entities.keys().map(|k| k.0).collect();
        let names: Vec<&str> = entities.keys().map(|k| k.1).collect();
        let labels: Vec<&str> = entities.values().copied().collect();
        let rows: Vec<(Uuid, String, String)> = sqlx::query_as(
            "INSERT INTO asset_entities (id, owner_id, organization_id, kind, name, label)
             SELECT i, $1, $2, k, n, l
             FROM UNNEST($3::uuid[], $4::text[], $5::text[], $6::text[]) AS t(i, k, n, l)
             ON CONFLICT (owner_id, kind, name)
             DO UPDATE SET last_seen = NOW(), label = EXCLUDED.label
             RETURNING id, kind, name",
        )
        .bind(owner)
        .bind(team)
        .bind(&new_ids)
        .bind(&kinds)
        .bind(&names)
        .bind(&labels)
        .fetch_all(&mut *tx)
        .await?;
        ids = rows.into_iter().map(|(id, k, n)| ((k, n), id)).collect();
    }
    let id_of = |e: &Entity| ids.get(&(e.kind.to_string(), e.name.clone())).copied();

    // What this domain had before this scan.
    let before: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT r.source, t.kind, t.name FROM asset_relationships r
         JOIN asset_entities t ON t.id = r.target_id
         WHERE r.owner_id = $1 AND r.root_domain = $2",
    )
    .bind(owner)
    .bind(&ex.root)
    .fetch_all(&mut *tx)
    .await?;
    let checks_before: HashSet<String> = before.iter().map(|b| b.0.clone()).collect();
    let targets_before: HashSet<(String, String)> =
        before.into_iter().map(|(_, k, n)| (k, n)).collect();

    let mut rel = (vec![], vec![], vec![], vec![], vec![], vec![], vec![]);
    for e in &ex.edges {
        let (Some(s), Some(t)) = (id_of(&e.source), id_of(&e.target)) else {
            continue;
        };
        rel.0.push(Uuid::new_v4());
        rel.1.push(s);
        rel.2.push(e.rel);
        rel.3.push(t);
        rel.4.push(e.confidence);
        rel.5.push(e.check);
        rel.6.push(e.evidence.clone());
    }
    if !rel.0.is_empty() {
        sqlx::query(
            "INSERT INTO asset_relationships (id, owner_id, organization_id, root_domain, source_id,
                                              type, target_id, confidence, source, evidence,
                                              first_scan_id, last_scan_id)
             SELECT i, $1, $2, $3, s, ty, t, c, ch, ev, $4, $4
             FROM UNNEST($5::uuid[], $6::uuid[], $7::text[], $8::uuid[], $9::text[], $10::text[],
                         $11::jsonb[]) AS x(i, s, ty, t, c, ch, ev)
             ON CONFLICT (owner_id, root_domain, source_id, type, target_id)
             DO UPDATE SET last_seen = NOW(), last_scan_id = EXCLUDED.last_scan_id,
                           ended_at = NULL, confidence = EXCLUDED.confidence,
                           source = EXCLUDED.source, evidence = EXCLUDED.evidence",
        )
        .bind(owner)
        .bind(team)
        .bind(&ex.root)
        .bind(scan_id)
        .bind(&rel.0)
        .bind(&rel.1)
        .bind(&rel.2)
        .bind(&rel.3)
        .bind(&rel.4)
        .bind(&rel.5)
        .bind(&rel.6)
        .execute(&mut *tx)
        .await?;
    }

    // What complete checks no longer see has ended. A scan that hit the cap
    // left things out, so it ends nothing.
    let mut ended = 0;
    if !ex.truncated {
        let (checks, sources): (Vec<&str>, Vec<Uuid>) = ex
            .covered
            .iter()
            .filter_map(|(c, e)| id_of(e).map(|id| (*c, id)))
            .unzip();
        if !checks.is_empty() {
            ended = sqlx::query(
                "UPDATE asset_relationships r SET ended_at = NOW()
                 FROM UNNEST($4::text[], $5::uuid[]) AS c(ch, sid)
                 WHERE r.owner_id = $1 AND r.root_domain = $2 AND r.ended_at IS NULL
                   AND r.source = c.ch AND r.source_id = c.sid
                   AND r.last_scan_id IS DISTINCT FROM $3",
            )
            .bind(owner)
            .bind(&ex.root)
            .bind(scan_id)
            .bind(&checks)
            .bind(&sources)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        }
    }
    tx.commit().await?;

    if ex.truncated {
        tracing::info!(root = %ex.root, "asset relationships: over {MAX_EDGES}, the rest left out");
    }
    Ok(Recorded {
        relationships: rel.0.len(),
        ended,
        new_third_parties: new_third_parties(&ex.edges, &checks_before, &targets_before),
    })
}

// ─── Handlers ─────────────────────────────────────────────────────────────

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("asset relationships request failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

/// The owner whose map is read: the caller, or a team they belong to.
async fn reader(state: &AppState, claims: &Claims, team: Option<Uuid>) -> Result<Uuid, ApiError> {
    let Some(team) = team else {
        return Ok(claims.sub);
    };
    member_role(state.db.pool(), team, claims.sub)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))?;
    Ok(team)
}

/// The host a finding is about: the host of a URL, or the name itself.
pub fn finding_host(asset: &str) -> Option<String> {
    if asset.contains("://") {
        host_of_url(asset)
    } else {
        clean_host(asset)
    }
}

fn entity_json(id: Uuid, kind: &str, name: &str, label: &str) -> Value {
    json!({ "id": id, "kind": kind, "name": name, "label": label })
}

#[derive(sqlx::FromRow)]
struct MapRow {
    id: Uuid,
    rel: String,
    confidence: String,
    source: String,
    evidence: Value,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    s_id: Uuid,
    s_kind: String,
    s_name: String,
    s_label: String,
    t_id: Uuid,
    t_kind: String,
    t_name: String,
    t_label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapQuery {
    pub domain: String,
    pub team_id: Option<Uuid>,
}

/// `GET /assets/map?domain=&teamId=`
pub async fn map(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<MapQuery>,
) -> Result<Json<Value>, ApiError> {
    let owner = reader(&state, &claims, q.team_id).await?;
    let Some(domain) = clean_host(&q.domain) else {
        return Err(err(StatusCode::BAD_REQUEST, "domain is required"));
    };
    let pool = state.db.pool();
    let rows: Vec<MapRow> = sqlx::query_as(
        "SELECT r.id, r.type AS rel, r.confidence, r.source, r.evidence, r.first_seen,
                r.last_seen, r.ended_at,
                s.id AS s_id, s.kind AS s_kind, s.name AS s_name, s.label AS s_label,
                t.id AS t_id, t.kind AS t_kind, t.name AS t_name, t.label AS t_label
         FROM asset_relationships r
         JOIN asset_entities s ON s.id = r.source_id
         JOIN asset_entities t ON t.id = r.target_id
         WHERE r.owner_id = $1 AND r.root_domain = $2
           AND (r.ended_at IS NULL OR r.ended_at > NOW() - make_interval(days => $3))
         ORDER BY r.type, s.name, t.name
         LIMIT $4",
    )
    .bind(owner)
    .bind(&domain)
    .bind(ENDED_SHOWN_DAYS)
    .bind(MAP_LIMIT)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let last_scan: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT MAX(started_at) FROM scan_runs WHERE owner_id = $1 AND root_domain = $2",
    )
    .bind(owner)
    .bind(&domain)
    .fetch_one(pool)
    .await
    .map_err(db_err)?;
    // Open findings, by the host they're about.
    let assets: Vec<String> = sqlx::query_scalar(
        "SELECT asset FROM findings WHERE owner_id = $1 AND root_domain = $2
           AND status IN ('new', 'confirmed', 'reopened')",
    )
    .bind(owner)
    .bind(&domain)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let mut open: HashMap<String, usize> = HashMap::new();
    for h in assets.iter().filter_map(|a| finding_host(a)) {
        *open.entry(h).or_default() += 1;
    }

    let mut entities: BTreeMap<Uuid, Value> = BTreeMap::new();
    let mut relationships = Vec::with_capacity(rows.len());
    for r in &rows {
        entities
            .entry(r.s_id)
            .or_insert_with(|| entity_json(r.s_id, &r.s_kind, &r.s_name, &r.s_label));
        entities
            .entry(r.t_id)
            .or_insert_with(|| entity_json(r.t_id, &r.t_kind, &r.t_name, &r.t_label));
        relationships.push(json!({
            "id": r.id,
            "type": r.rel,
            "source": r.s_id,
            "target": r.t_id,
            "confidence": r.confidence,
            "check": r.source,
            "evidence": r.evidence,
            "firstSeen": r.first_seen,
            "lastSeen": r.last_seen,
            "endedAt": r.ended_at,
        }));
    }
    let entities: Vec<Value> = entities
        .into_values()
        .map(|mut e| {
            if e["kind"] == "host" {
                let n = e["name"]
                    .as_str()
                    .and_then(|h| open.get(h))
                    .copied()
                    .unwrap_or(0);
                e["openFindings"] = json!(n);
            }
            e
        })
        .collect();
    Ok(Json(json!({
        "domain": domain,
        "lastScanAt": last_scan,
        "truncated": rows.len() as i64 >= MAP_LIMIT,
        "entities": entities,
        "relationships": relationships,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependentsQuery {
    pub entity: Uuid,
    pub team_id: Option<Uuid>,
}

#[derive(sqlx::FromRow)]
struct DependentRow {
    root_domain: String,
    rel: String,
    source: String,
    last_seen: DateTime<Utc>,
    s_id: Uuid,
    s_kind: String,
    s_name: String,
    s_label: String,
}

/// `GET /assets/dependents?entity=&teamId=`: what currently depends on an
/// entity, across all the owner's domains.
pub async fn dependents(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DependentsQuery>,
) -> Result<Json<Value>, ApiError> {
    let owner = reader(&state, &claims, q.team_id).await?;
    let pool = state.db.pool();
    let entity: Option<(Uuid, String, String, String)> = sqlx::query_as(
        "SELECT id, kind, name, label FROM asset_entities WHERE id = $1 AND owner_id = $2",
    )
    .bind(q.entity)
    .bind(owner)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    let Some((id, kind, name, label)) = entity else {
        return Err(err(StatusCode::NOT_FOUND, "not found"));
    };
    let rows: Vec<DependentRow> = sqlx::query_as(
        "SELECT r.root_domain, r.type AS rel, r.source, r.last_seen,
                s.id AS s_id, s.kind AS s_kind, s.name AS s_name, s.label AS s_label
         FROM asset_relationships r JOIN asset_entities s ON s.id = r.source_id
         WHERE r.owner_id = $1 AND r.target_id = $2 AND r.ended_at IS NULL
         ORDER BY r.root_domain, s.name
         LIMIT $3",
    )
    .bind(owner)
    .bind(id)
    .bind(DEPENDENTS_LIMIT)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let dependents: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "rootDomain": r.root_domain,
                "type": r.rel,
                "check": r.source,
                "lastSeen": r.last_seen,
                "source": entity_json(r.s_id, &r.s_kind, &r.s_name, &r.s_label),
            })
        })
        .collect();
    let domains: HashSet<&str> = rows.iter().map(|r| r.root_domain.as_str()).collect();
    Ok(Json(json!({
        "entity": entity_json(id, &kind, &name, &label),
        "domains": domains.len(),
        "dependents": dependents,
    })))
}

// ─── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Value {
        json!({
            "rootDomain": "example.com",
            "host": "www.example.com",
            "subdomains": {
                "available": true,
                "truncated": false,
                "items": [
                    {"name": "www.example.com", "status": "live", "ips": ["203.0.113.7"],
                     "cname": "d111.cloudfront.net"},
                    {"name": "old.example.com", "status": "nxdomain", "ips": [],
                     "cname": "gone.herokuapp.com"},
                    {"name": "docs.example.com", "status": "live", "ips": ["203.0.113.9"],
                     "cname": "www.example.com"},
                    {"name": "later.example.com", "status": "unchecked", "ips": [], "cname": null},
                    {"name": "elsewhere.org", "status": "live", "ips": ["198.51.100.1"], "cname": null},
                    {"name": "example.com", "status": "live", "ips": ["203.0.113.7"], "cname": null}
                ]
            },
            "javascript": {
                "available": true,
                "pageUrl": "https://www.example.com/",
                "scriptHosts": ["www.example.com", "cdn.jsdelivr.net", "static.example.com"]
            },
            "email": {
                "available": true,
                "spf": ["v=spf1 include:_spf.google.com ~include:mail.unknown-sender.io -all"]
            },
            "tls": {
                "available": true,
                "host": "www.example.com",
                "certificate": {"issuer": "R11", "issuerOrganization": "Let's Encrypt", "notAfter": "2027-01-01T00:00:00Z"}
            },
            "cve": {
                "available": false,
                "host": "www.example.com",
                "components": [{"key": "nginx", "name": "nginx", "version": "1.18.0",
                                "seen": "Server: nginx/1.18.0"}],
                "unversioned": [{"key": "php", "name": "PHP", "seen": "X-Powered-By: PHP"}]
            }
        })
    }

    fn has(ex: &Extracted, source: &str, rel: &str, target: &str) -> bool {
        ex.edges
            .iter()
            .any(|e| e.source.name == source && e.rel == rel && e.target.name == target)
    }

    #[test]
    fn extracts_each_kind_of_relationship() {
        let ex = extract(&report());
        assert_eq!(ex.root, "example.com");
        assert!(!ex.truncated);
        assert!(has(&ex, "example.com", "has_subdomain", "www.example.com"));
        assert!(has(&ex, "www.example.com", "resolves_to", "203.0.113.7"));
        assert!(has(
            &ex,
            "www.example.com",
            "aliases",
            "d111.cloudfront.net"
        ));
        assert!(has(&ex, "www.example.com", "hosted_on", "aws-cloudfront"));
        assert!(has(&ex, "old.example.com", "hosted_on", "heroku"));
        assert!(has(
            &ex,
            "www.example.com",
            "loads_script_from",
            "cdn.jsdelivr.net"
        ));
        assert!(has(
            &ex,
            "www.example.com",
            "loads_script_from",
            "static.example.com"
        ));
        assert!(has(
            &ex,
            "example.com",
            "sends_mail_via",
            "google-workspace"
        ));
        assert!(has(
            &ex,
            "example.com",
            "sends_mail_via",
            "mail.unknown-sender.io"
        ));
        assert!(has(
            &ex,
            "www.example.com",
            "certificate_from",
            "let's encrypt"
        ));
        assert!(has(&ex, "www.example.com", "runs", "nginx"));
        assert!(has(&ex, "www.example.com", "runs", "php"));
        // The root is a host too, but not its own subdomain.
        assert!(!has(&ex, "example.com", "has_subdomain", "example.com"));
        assert!(has(&ex, "example.com", "resolves_to", "203.0.113.7"));
        // Names outside the domain aren't its subdomains.
        assert!(!ex.edges.iter().any(|e| e.source.name == "elsewhere.org"));
        // A page doesn't load scripts from itself.
        assert!(!has(
            &ex,
            "www.example.com",
            "loads_script_from",
            "www.example.com"
        ));
    }

    #[test]
    fn kinds_labels_and_confidence() {
        let ex = extract(&report());
        let find = |rel: &str, target: &str| {
            ex.edges
                .iter()
                .find(|e| e.rel == rel && e.target.name == target)
                .unwrap()
                .clone()
        };
        assert_eq!(
            find("aliases", "d111.cloudfront.net").target.kind,
            "external_host"
        );
        assert_eq!(find("aliases", "www.example.com").target.kind, "host");
        let cf = find("hosted_on", "aws-cloudfront");
        assert_eq!(
            (cf.target.kind, cf.target.label.as_str()),
            ("provider", "AWS CloudFront")
        );
        assert_eq!(
            find("sends_mail_via", "google-workspace").confidence,
            "high"
        );
        assert_eq!(
            find("sends_mail_via", "mail.unknown-sender.io").confidence,
            "medium"
        );
        assert_eq!(
            find("certificate_from", "let's encrypt").target.label,
            "Let's Encrypt"
        );
        // The intermediate's own name is kept as evidence.
        assert_eq!(
            find("certificate_from", "let's encrypt").evidence["issuer"],
            "R11"
        );
        let nginx = find("runs", "nginx");
        assert_eq!(nginx.evidence["version"], "1.18.0");
        assert_eq!(nginx.confidence, "medium");
    }

    #[test]
    fn only_complete_checks_cover_their_sources() {
        let ex = extract(&report());
        let covered: Vec<(&str, &str)> = ex
            .covered
            .iter()
            .map(|(c, e)| (*c, e.name.as_str()))
            .collect();
        assert!(covered.contains(&("subdomains", "example.com")));
        assert!(covered.contains(&("dns", "www.example.com")));
        assert!(covered.contains(&("dns", "old.example.com")));
        // Not resolved this time: what it pointed at isn't known to be gone.
        assert!(!covered.contains(&("dns", "later.example.com")));
        assert!(covered.contains(&("javascript", "www.example.com")));
        assert!(covered.contains(&("email", "example.com")));
        assert!(covered.contains(&("tls", "www.example.com")));
        // Detection ran even though a lookup failed.
        assert!(covered.contains(&("cve", "www.example.com")));

        let mut r = report();
        r["subdomains"]["truncated"] = json!(true);
        r["javascript"]["available"] = json!(false);
        r["email"] = json!({ "available": false, "error": "DNS didn't answer" });
        r["tls"]["available"] = json!(false);
        let ex = extract(&r);
        let checks: HashSet<&str> = ex.covered.iter().map(|(c, _)| *c).collect();
        assert!(!checks.contains("subdomains"));
        assert!(!checks.contains("javascript"));
        assert!(!checks.contains("email"));
        assert!(!checks.contains("tls"));
        // A cut-short list still lists real subdomains.
        assert!(has(&ex, "example.com", "has_subdomain", "www.example.com"));
        assert!(!ex
            .edges
            .iter()
            .any(|e| e.check == "javascript" || e.check == "email"));
    }

    #[test]
    fn an_empty_or_odd_report_gives_nothing() {
        let ex = extract(&json!({}));
        assert!(ex.root.is_empty() && ex.edges.is_empty() && ex.covered.is_empty());
        let ex = extract(
            &json!({ "rootDomain": "example.com", "subdomains": { "items": [
                {"name": "*.example.com", "status": "live", "ips": ["not an ip"], "cname": "x y"}
            ]}}),
        );
        assert!(ex.edges.is_empty());
    }

    #[test]
    fn caps_the_relationships_and_says_so() {
        let items: Vec<Value> = (0..MAX_EDGES + 5)
            .map(|i| json!({ "name": format!("h{i}.example.com"), "status": "unchecked" }))
            .collect();
        let ex = extract(&json!({
            "rootDomain": "example.com",
            "subdomains": { "available": true, "items": items }
        }));
        assert_eq!(ex.edges.len(), MAX_EDGES);
        assert!(ex.truncated);
    }

    #[test]
    fn provider_suffixes_match_whole_labels() {
        assert_eq!(
            provider_for("d1.cloudfront.net", |p| p.cname).unwrap().id,
            "aws-cloudfront"
        );
        assert_eq!(
            provider_for("b.s3.amazonaws.com", |p| p.cname).unwrap().id,
            "aws"
        );
        assert!(provider_for("notcloudfront.net", |p| p.cname).is_none());
        assert_eq!(
            provider_for("_spf.google.com", |p| p.spf).unwrap().id,
            "google-workspace"
        );
        assert!(provider_for("_spf.google.com", |p| p.cname).is_none());
    }

    #[test]
    fn spf_includes_reads_includes_and_redirects() {
        let got = spf_includes(&[
            "v=spf1 +include:_spf.google.com include:%{d}.spf.example ip4:1.2.3.4 ~all",
            "v=spf1 redirect=_spf.Example.net. include:_spf.google.com",
        ]);
        assert_eq!(got, ["_spf.google.com", "_spf.example.net"]);
    }

    #[test]
    fn finding_hosts() {
        assert_eq!(
            finding_host("old.example.com").as_deref(),
            Some("old.example.com")
        );
        assert_eq!(
            finding_host("https://www.Example.com/app.js").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(finding_host("example.com:dmarc"), None);
    }

    #[test]
    fn new_third_parties_skip_baselines_and_known_ones() {
        let ex = extract(&report());
        let none = new_third_parties(&ex.edges, &HashSet::new(), &HashSet::new());
        assert!(
            none.is_empty(),
            "a check's first relationships are the baseline"
        );

        let checks: HashSet<String> = ["dns", "javascript"].map(String::from).into();
        let known: HashSet<(String, String)> =
            [("provider".to_string(), "heroku".to_string())].into();
        let new = new_third_parties(&ex.edges, &checks, &known);
        let names: Vec<&str> = new.iter().map(|v| v["name"].as_str().unwrap()).collect();
        // Email had no earlier relationships, so its includes are a baseline,
        // and static.example.com is the domain's own host, not a third party.
        assert_eq!(names, ["aws-cloudfront", "cdn.jsdelivr.net"]);
        assert_eq!(new[0]["label"], "AWS CloudFront");
        assert_eq!(new[0]["via"], "www.example.com");
        assert_eq!(new[1]["type"], "loads_script_from");
    }

    /// Records two scans and reads the map back. Needs
    /// `API_GATEWAY_DATABASE_URL`; skipped without it.
    #[tokio::test]
    async fn records_ends_and_reports_new_third_parties() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let owner = Uuid::new_v4();
        let scan = || {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO scan_runs (id, owner_id, created_by, root_domain, target_url,
                                            scanner_version, status, started_at)
                     VALUES ($1, $2, $2, 'example.com', 'https://www.example.com/', 't',
                             'complete', NOW())",
                )
                .bind(id)
                .bind(owner)
                .execute(&pool)
                .await
                .unwrap();
                id
            }
        };

        // The first scan is the baseline.
        let first = record(&pool, owner, None, scan().await, &extract(&report()))
            .await
            .unwrap();
        assert!(first.relationships > 10);
        assert!(first.new_third_parties.is_empty());
        assert_eq!(first.ended, 0);

        // Next: a new script host; old.example.com no longer points at
        // Heroku; email couldn't be checked, so its relationships stay.
        let mut r = report();
        r["javascript"]["scriptHosts"] = json!(["cdn.jsdelivr.net", "evil.example.net"]);
        r["subdomains"]["items"][1]["cname"] = json!(null);
        r["email"] = json!({ "available": false });
        let second_id = scan().await;
        let second = record(&pool, owner, None, second_id, &extract(&r))
            .await
            .unwrap();
        let names: Vec<&str> = second
            .new_third_parties
            .iter()
            .map(|v| v["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["evil.example.net"]);
        // Ended: static.example.com script, old → heroku, old → gone.herokuapp.com.
        assert_eq!(second.ended, 3);

        let state: Vec<(String, String, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT r.type, t.name, r.ended_at FROM asset_relationships r
             JOIN asset_entities t ON t.id = r.target_id
             WHERE r.owner_id = $1 ORDER BY r.type, t.name",
        )
        .bind(owner)
        .fetch_all(&pool)
        .await
        .unwrap();
        let ended = |rel: &str, name: &str| {
            state
                .iter()
                .find(|s| s.0 == rel && s.1 == name)
                .map(|s| s.2.is_some())
        };
        assert_eq!(ended("hosted_on", "heroku"), Some(true));
        assert_eq!(ended("loads_script_from", "static.example.com"), Some(true));
        assert_eq!(ended("loads_script_from", "cdn.jsdelivr.net"), Some(false));
        assert_eq!(ended("sends_mail_via", "google-workspace"), Some(false));
        assert_eq!(ended("hosted_on", "aws-cloudfront"), Some(false));

        // One entity per thing, however many scans saw it.
        let ips: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM asset_entities WHERE owner_id = $1 AND name = '203.0.113.7'",
        )
        .bind(owner)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(ips, 1);

        // Seen again, it comes back.
        let third = record(&pool, owner, None, scan().await, &extract(&report()))
            .await
            .unwrap();
        assert!(
            third.new_third_parties.is_empty(),
            "heroku was known before"
        );
        let heroku_back: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT r.ended_at FROM asset_relationships r JOIN asset_entities t ON t.id = r.target_id
             WHERE r.owner_id = $1 AND r.type = 'hosted_on' AND t.name = 'heroku'",
        )
        .bind(owner)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(heroku_back.is_none());
    }
}
