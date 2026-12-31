/// URL scanner for detecting phishing, malware distribution, and malicious websites
///
/// Features:
/// - Domain reputation checking
/// - URL pattern analysis
/// - Phishing detection
/// - Malicious link detection
/// - Safe browsing integration
/// - Certificate validation (facts come from a real handshake, never placeholders)
/// - SSRF controls: only public http(s) destinations, re-checked on every redirect
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tracing::{info, warn};
use url::{Host, Url};
use uuid::Uuid;

use super::abuse_ch::{AbuseChClient, ThreatIntelMatch, ThreatIntelReport};
use super::url_model::{UrlModelClient, UrlModelConfig, UrlModelOutcome};
use super::url_policy::{
    is_fetch_refusal, is_public_ip, parse_certificate, refusal, validate_url_policy,
    MAX_FETCH_BYTES,
};
use super::url_reputation::{UrlReputationClient, UrlReputationReport};
use super::{
    ArtifactType, Finding, FindingCategory, ScanResult, Scanner, ScannerConfig, ThreatLevel,
};

/// Configuration for URL scanner
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlScannerConfig {
    pub base: ScannerConfig,
    pub check_reputation: bool,
    pub check_ssl: bool,
    pub check_phishing_patterns: bool,
    pub check_redirect_chain: bool,
    pub max_redirects: usize,
    pub timeout_seconds: u64,
    pub user_agent: String,
}

impl Default for UrlScannerConfig {
    fn default() -> Self {
        Self {
            base: ScannerConfig {
                scanner_name: "URL Scanner".to_string(),
                max_file_size_mb: 10,
                timeout_seconds: 30,
                ..Default::default()
            },
            check_reputation: true,
            check_ssl: true,
            check_phishing_patterns: true,
            check_redirect_chain: true,
            max_redirects: 5,
            timeout_seconds: 30,
            user_agent: "Mozilla/5.0 (Verdyx URL Scanner)".to_string(),
        }
    }
}

/// Detailed URL scan result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlScanResult {
    pub base: ScanResult,
    pub url_info: UrlInfo,
    pub domain_reputation: DomainReputation,
    pub phishing_indicators: Vec<PhishingIndicator>,
    pub redirect_chain: Vec<String>,
    pub ssl_info: Option<SslInfo>,
    pub content_analysis: Option<ContentAnalysis>,
    /// URLhaus / ThreatFox results; `None` when no abuse.ch key is configured.
    #[serde(default)]
    pub threat_intel: Option<ThreatIntelReport>,
    /// VirusTotal, Google Safe Browsing and domain age; `None` when the
    /// destination was blocked and nothing was looked up.
    #[serde(default)]
    pub reputation: Option<UrlReputationReport>,
    /// What the URL model said, from the address and the fetched page.
    /// `None` when it isn't configured, the URL was blocked, or the scan was
    /// stored before the model existed.
    #[serde(default)]
    pub url_model: Option<UrlModelOutcome>,
}

/// Whether a fetched response is a page the URL model was trained on: the
/// collector keeps only successful HTML or text pages, so a download, a PDF
/// or an error page is scored on the address alone.
pub(crate) fn is_model_page(status: u16, content_type: Option<&str>) -> bool {
    if !(200..300).contains(&status) {
        return false;
    }
    match content_type {
        None => true,
        Some(ct) => {
            let ct = ct.trim().to_ascii_lowercase();
            ct.is_empty() || ct.contains("html") || ct.starts_with("text/")
        }
    }
}

/// The URL model's view of a redirect chain (start URL first): the final URL
/// when there were redirects, and every URL that redirected.
pub(crate) fn url_model_route(chain: &[String]) -> (Option<String>, Vec<String>) {
    match chain.split_last() {
        Some((last, rest)) if !rest.is_empty() => (Some(last.clone()), rest.to_vec()),
        _ => (None, vec![]),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlInfo {
    pub original_url: String,
    pub parsed_url: ParsedUrl,
    pub is_shortened: bool,
    pub is_ip_based: bool,
    pub has_suspicious_tld: bool,
    pub url_length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedUrl {
    pub scheme: String,
    pub domain: String,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainReputation {
    pub domain: String,
    pub age_days: Option<u64>,
    pub is_newly_registered: bool,
    pub is_on_blocklist: bool,
    pub reputation_score: f32,
    pub category: DomainCategory,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DomainCategory {
    Trusted,
    Unknown,
    Suspicious,
    Malicious,
    Phishing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishingIndicator {
    pub indicator_type: PhishingIndicatorType,
    pub description: String,
    pub severity: ThreatLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PhishingIndicatorType {
    SuspiciousKeywords,
    BrandImpersonation,
    UrlObfuscation,
    HomographAttack,
    ExcessiveSubdomains,
    SuspiciousTld,
    IpAddress,
    MismatchedDomain,
    /// A sign-in page for a brand served from cloud storage or free hosting.
    HostedPhishingPage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SslInfo {
    pub has_ssl: bool,
    pub is_valid: bool,
    pub issuer: Option<String>,
    pub expiry_days: Option<i64>,
    pub certificate_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentAnalysis {
    pub title: Option<String>,
    pub has_login_form: bool,
    pub has_password_field: bool,
    pub external_links_count: usize,
    pub suspicious_scripts: Vec<String>,
    /// What the page presents itself as and where its forms send data.
    #[serde(default)]
    pub signals: super::phishing_pages::PageSignals,
}

/// URL scanner implementation
pub struct UrlScanner {
    config: UrlScannerConfig,
    abuse_ch: Option<AbuseChClient>,
    reputation: Option<UrlReputationClient>,
    blocklist_domains: Vec<String>,
    blocklist_keywords: Vec<String>,
    suspicious_tlds: Vec<String>,
    url_shortener_domains: Vec<String>,
    trusted_domains: Vec<String>,
    phishing_keywords: Vec<String>,
    url_model: UrlModelClient,
}

#[async_trait::async_trait]
impl Scanner for UrlScanner {
    type Config = UrlScannerConfig;
    type Result = UrlScanResult;

    fn new(config: Self::Config) -> Result<Self> {
        info!("Initializing URL scanner");

        let abuse_ch = AbuseChClient::from_env();
        if abuse_ch.is_some() {
            info!("URL scanner: URLhaus and ThreatFox lookups enabled");
        } else {
            info!("URL scanner: ABUSE_CH_API_KEY not set; URLhaus and ThreatFox skipped");
        }

        let reputation = match UrlReputationClient::from_env() {
            Ok(client) => {
                info!(
                    "URL scanner: domain age on; VirusTotal {}; Google Safe Browsing {}",
                    if client.virustotal_enabled() {
                        "on"
                    } else {
                        "off (VIRUSTOTAL_API_KEY not set)"
                    },
                    if client.safe_browsing_enabled() {
                        "on"
                    } else {
                        "off (GOOGLE_SAFE_BROWSING_API_KEY not set)"
                    },
                );
                Some(client)
            }
            Err(e) => {
                warn!("URL scanner: reputation lookups disabled: {e}");
                None
            }
        };

        let url_model = UrlModelClient::new(UrlModelConfig::default());
        if url_model.is_configured() {
            info!("URL scanner: URL model on");
        }

        Ok(Self {
            config,
            abuse_ch,
            reputation,
            url_model,
            blocklist_domains: Self::load_blocklist_domains(),
            blocklist_keywords: Self::load_blocklist_keywords(),
            suspicious_tlds: Self::load_suspicious_tlds(),
            url_shortener_domains: Self::load_url_shortener_domains(),
            trusted_domains: Self::load_trusted_domains(),
            phishing_keywords: Self::load_phishing_keywords(),
        })
    }

    async fn scan(
        &self,
        data: &[u8],
        _metadata: Option<HashMap<String, String>>,
    ) -> Result<Self::Result> {
        self.check(data, true).await
    }

    fn get_stats(&self) -> HashMap<String, String> {
        let mut stats = HashMap::new();
        stats.insert(
            "scanner_name".to_string(),
            self.config.base.scanner_name.clone(),
        );
        stats.insert(
            "blocklist_domains".to_string(),
            self.blocklist_domains.len().to_string(),
        );
        stats.insert(
            "suspicious_tlds".to_string(),
            self.suspicious_tlds.len().to_string(),
        );
        stats.insert(
            "trusted_domains".to_string(),
            self.trusted_domains.len().to_string(),
        );
        stats
    }

    fn health_check(&self) -> bool {
        self.config.base.enabled
    }
}

impl UrlScanner {
    /// Checks a link without contacting the site it points to, for links in
    /// emails: opening one can tell the sender it was read, or follow an
    /// "unsubscribe" or "confirm" link. Lookup services are asked about
    /// [`lookup_form`], not the whole link.
    pub async fn look_up(&self, link: &str) -> Result<UrlScanResult> {
        self.check(link.as_bytes(), false).await
    }

    /// `open`: whether the site itself may be contacted.
    async fn check(&self, data: &[u8], open: bool) -> Result<UrlScanResult> {
        let start_time = std::time::Instant::now();

        // Convert data to URL string
        let url_string =
            String::from_utf8(data.to_vec()).map_err(|_| anyhow!("Invalid UTF-8 in URL"))?;
        let url_string = url_string.trim();

        info!("Starting URL scan for: {}", url_string);

        let mut base_result = ScanResult::new(ArtifactType::Url);

        // Parse URL
        let parsed = Url::parse(url_string).map_err(|e| anyhow!("Invalid URL format: {e}"))?;

        // Gather URL information
        let url_info = self.analyze_url(&parsed);

        // Check domain reputation
        let mut domain_reputation = if self.config.check_reputation {
            self.check_domain_reputation(&url_info.parsed_url.domain)
        } else {
            DomainReputation {
                domain: url_info.parsed_url.domain.clone(),
                age_days: None,
                is_newly_registered: false,
                is_on_blocklist: false,
                reputation_score: 0.5,
                category: DomainCategory::Unknown,
            }
        };

        // Add findings based on domain reputation
        if domain_reputation.is_on_blocklist {
            base_result.add_finding(Finding {
                finding_id: Uuid::new_v4(),
                category: FindingCategory::Malware,
                title: "Domain on blocklist".to_string(),
                description: format!(
                    "Domain {} is on known malicious blocklist",
                    domain_reputation.domain
                ),
                severity: ThreatLevel::Critical,
                evidence: vec![format!("Blocklist match: {}", domain_reputation.domain)],
                recommendation: Some("Block access immediately".to_string()),
            });
        }

        // Check for phishing patterns
        let phishing_indicators = if self.config.check_phishing_patterns {
            self.check_phishing_patterns(&url_info, &parsed)
        } else {
            Vec::new()
        };

        // Add phishing findings
        for indicator in &phishing_indicators {
            let category = if matches!(
                indicator.indicator_type,
                PhishingIndicatorType::BrandImpersonation
                    | PhishingIndicatorType::HostedPhishingPage
            ) {
                FindingCategory::Phishing
            } else {
                FindingCategory::Suspicious
            };

            base_result.add_finding(Finding {
                finding_id: Uuid::new_v4(),
                category,
                title: match indicator.indicator_type {
                    PhishingIndicatorType::HostedPhishingPage => {
                        "Sign-in page on shared hosting".to_string()
                    }
                    ref other => format!("Phishing indicator: {other:?}"),
                },
                description: indicator.description.clone(),
                severity: indicator.severity.clone(),
                evidence: vec![url_string.to_string()],
                recommendation: Some("Verify legitimacy before accessing".to_string()),
            });
        }

        // Refuse private, link-local, and metadata destinations before any
        // socket is opened. Hostnames that only fail once DNS is consulted are
        // rejected inside the fetch helpers, still before connect.
        let mut fetch_denials: Vec<String> = Vec::new();
        let start_blocked = if let Err(e) = validate_url_policy(&parsed) {
            fetch_denials.push(e.to_string());
            true
        } else {
            false
        };

        // Check redirect chain. Each hop is validated and DNS-pinned; a blocked
        // Location is recorded and not requested.
        let redirect_chain = if start_blocked || !open || !self.config.check_redirect_chain {
            vec![url_string.to_string()]
        } else {
            let inspection = self.inspect_redirects(&parsed).await;
            if let Some(denied) = inspection.denied {
                push_denial(&mut fetch_denials, denied);
            }
            inspection.visited
        };

        let asked = if open {
            parsed.clone()
        } else {
            lookup_form(&parsed)
        };

        // Known-bad lookups for the submitted URL and, after redirects, the
        // final destination. Blocked (private) destinations are never sent to
        // a third party.
        let threat_intel = match &self.abuse_ch {
            Some(client) if !start_blocked => {
                let mut report = client.check_url(&asked).await;
                if let Some(last) = redirect_chain
                    .last()
                    .filter(|u| open && u.as_str() != parsed.as_str())
                    .and_then(|u| Url::parse(u).ok())
                {
                    report.merge(client.check_url(&last).await);
                }
                for m in &report.matches {
                    if let Some(finding) =
                        threat_intel_finding(m, self.is_trusted_domain(&url_info.parsed_url.domain))
                    {
                        base_result.add_finding(finding);
                    }
                }
                Some(report)
            }
            _ => None,
        };

        // VirusTotal, Safe Browsing and domain age. Like the feeds above, a
        // blocked (private) destination is never sent to a third party. A
        // well-known site's or an IP address's age says nothing, so it isn't
        // looked up.
        let reputation = match &self.reputation {
            Some(client) if !start_blocked => {
                let check_age =
                    !url_info.is_ip_based && !self.is_trusted_domain(&url_info.parsed_url.domain);
                Some(client.check(&asked, check_age).await)
            }
            _ => None,
        };
        if let Some(age) = reputation.as_ref().and_then(|r| r.domain_age.as_ref()) {
            domain_reputation.age_days = Some(age.age_days.max(0) as u64);
            domain_reputation.is_newly_registered = age.age_days < NEW_DOMAIN_DAYS;
            if let Some(finding) = domain_age_finding(age) {
                base_result.add_finding(finding);
            }
        }

        if redirect_chain.len() > 1 {
            base_result.add_finding(Finding {
                finding_id: Uuid::new_v4(),
                category: FindingCategory::Suspicious,
                title: "Multiple redirects detected".to_string(),
                description: format!("URL redirects {} times", redirect_chain.len() - 1),
                severity: ThreatLevel::Low,
                evidence: redirect_chain.clone(),
                recommendation: Some(
                    "Review redirect chain for malicious destinations".to_string(),
                ),
            });
        }

        // Check TLS only by performing a handshake to a destination that already
        // passed the SSRF policy. Issuer and expiry stay empty unless a peer
        // certificate was actually parsed.
        let ssl_info = if open && self.config.check_ssl && parsed.scheme() == "https" {
            if start_blocked {
                Some(ssl_not_checked(
                    fetch_denials
                        .first()
                        .map(String::as_str)
                        .unwrap_or("destination blocked before TLS handshake"),
                ))
            } else {
                Some(self.check_ssl(&parsed).await)
            }
        } else {
            None
        };

        if let Some(ref ssl) = ssl_info {
            let refused = ssl.certificate_errors.iter().any(|e| is_fetch_refusal(e));
            if refused {
                if let Some(reason) = ssl.certificate_errors.iter().find(|e| is_fetch_refusal(e)) {
                    push_denial(&mut fetch_denials, reason.clone());
                }
            } else if !ssl.has_ssl || !ssl.is_valid {
                let detail = if ssl.certificate_errors.is_empty() {
                    "HTTPS endpoint did not present a trusted certificate".to_string()
                } else {
                    ssl.certificate_errors.join(", ")
                };
                base_result.add_finding(Finding {
                    finding_id: Uuid::new_v4(),
                    category: FindingCategory::Suspicious,
                    title: "TLS check failed".to_string(),
                    description: detail,
                    severity: ThreatLevel::High,
                    evidence: ssl.certificate_errors.clone(),
                    recommendation: Some("Do not enter sensitive information".to_string()),
                });
            }
        }

        // Fetch page content only when the submitted URL itself is allowed.
        // Redirects inside the fetch are validated the same way. The page is
        // kept only for the URL model, below, and is never stored.
        let mut page_html: Option<String> = None;
        let content_analysis = if start_blocked || !open {
            None
        } else {
            match self.analyze_content(&parsed).await {
                Ok((content, html)) => {
                    page_html = html;
                    Some(content)
                }
                Err(e) => {
                    let msg = e.to_string();
                    if is_fetch_refusal(&msg) {
                        push_denial(&mut fetch_denials, msg);
                    } else {
                        warn!("Content analysis skipped: {}", e);
                    }
                    None
                }
            }
        };

        // The URL model scores the address, the redirects and the page, if
        // there is one. A blocked URL is never sent.
        let url_model = if start_blocked {
            None
        } else {
            let (final_url, redirects) = url_model_route(&redirect_chain);
            self.url_model
                .score(
                    url_string,
                    final_url.as_deref(),
                    &redirects,
                    page_html.as_deref(),
                )
                .await
        };
        drop(page_html);

        for reason in &fetch_denials {
            base_result.add_finding(Finding {
                finding_id: Uuid::new_v4(),
                category: FindingCategory::NetworkThreat,
                title: "Outbound fetch blocked".to_string(),
                description: reason.clone(),
                severity: ThreatLevel::High,
                evidence: vec![url_string.to_string(), reason.clone()],
                recommendation: Some(
                    "The URL or a redirect target is not a public http(s) address and was not requested."
                        .to_string(),
                ),
            });
        }

        if let Some(ref content) = content_analysis {
            if content.has_login_form && content.has_password_field {
                base_result.add_finding(Finding {
                    finding_id: Uuid::new_v4(),
                    category: FindingCategory::Suspicious,
                    title: "Login form detected".to_string(),
                    description: "Page contains login form - verify legitimacy".to_string(),
                    severity: ThreatLevel::Medium,
                    evidence: vec!["Login form present".to_string()],
                    recommendation: Some("Verify domain matches expected service".to_string()),
                });
            }

            if content.has_password_field {
                for (severity, title, description) in
                    password_page_findings(&url_info.parsed_url.domain, &content.signals)
                {
                    base_result.add_finding(Finding {
                        finding_id: Uuid::new_v4(),
                        category: FindingCategory::Phishing,
                        title,
                        description,
                        severity,
                        evidence: vec![url_string.to_string()],
                        recommendation: Some("Do not enter a password on this page".to_string()),
                    });
                }
            }

            if !content.suspicious_scripts.is_empty() {
                base_result.add_finding(Finding {
                    finding_id: Uuid::new_v4(),
                    category: FindingCategory::Suspicious,
                    title: "Suspicious scripts detected".to_string(),
                    description: format!(
                        "{} suspicious scripts found",
                        content.suspicious_scripts.len()
                    ),
                    severity: ThreatLevel::Medium,
                    evidence: content.suspicious_scripts.clone(),
                    recommendation: Some("Review page source for malicious code".to_string()),
                });
            }
        }

        // Unopened, an http:// link may well redirect to https://.
        if open {
            if let Some(finding) = unencrypted_finding(&parsed, &redirect_chain, &content_analysis)
            {
                base_result.add_finding(finding);
            }
        }

        let scan_duration_ms = start_time.elapsed().as_millis() as u64;
        base_result.scan_duration_ms = scan_duration_ms;

        info!(
            "URL scan completed in {}ms - Verdict: {:?}",
            scan_duration_ms, base_result.verdict
        );

        Ok(UrlScanResult {
            base: base_result,
            url_info,
            domain_reputation,
            phishing_indicators,
            redirect_chain,
            ssl_info,
            content_analysis,
            threat_intel,
            reputation,
            url_model,
        })
    }
}

impl UrlScanner {
    /// Use this URL model client instead of the one configured from the
    /// environment.
    pub fn with_url_model(mut self, client: UrlModelClient) -> Self {
        self.url_model = client;
        self
    }

    /// Analyze URL structure
    fn analyze_url(&self, parsed: &Url) -> UrlInfo {
        let domain = parsed.host_str().unwrap_or("").to_string();

        let is_shortened = self
            .url_shortener_domains
            .iter()
            .any(|d| domain.contains(d));
        let is_ip_based = domain.parse::<std::net::IpAddr>().is_ok();
        let has_suspicious_tld = self.suspicious_tlds.iter().any(|tld| domain.ends_with(tld));

        let parsed_url = ParsedUrl {
            scheme: parsed.scheme().to_string(),
            domain: domain.clone(),
            path: parsed.path().to_string(),
            query: parsed.query().map(|s| s.to_string()),
            fragment: parsed.fragment().map(|s| s.to_string()),
            port: parsed.port(),
        };

        UrlInfo {
            original_url: parsed.to_string(),
            parsed_url,
            is_shortened,
            is_ip_based,
            has_suspicious_tld,
            url_length: parsed.as_str().len(),
        }
    }

    /// Check domain reputation
    fn check_domain_reputation(&self, domain: &str) -> DomainReputation {
        let is_on_blocklist = self
            .blocklist_domains
            .iter()
            .any(|d| domain_matches(domain, d));
        let is_trusted = self.is_trusted_domain(domain);

        let category = if is_on_blocklist {
            DomainCategory::Malicious
        } else if is_trusted {
            DomainCategory::Trusted
        } else {
            DomainCategory::Unknown
        };

        let reputation_score = if is_trusted {
            0.9
        } else if is_on_blocklist {
            0.1
        } else {
            0.5
        };

        DomainReputation {
            domain: domain.to_string(),
            age_days: None,             // Would query WHOIS in production
            is_newly_registered: false, // Would check WHOIS registration date
            is_on_blocklist,
            reputation_score,
            category,
        }
    }

    pub fn is_trusted_domain(&self, domain: &str) -> bool {
        self.trusted_domains
            .iter()
            .any(|d| domain_matches(domain, d))
    }

    /// Check for phishing patterns
    fn check_phishing_patterns(&self, url_info: &UrlInfo, _parsed: &Url) -> Vec<PhishingIndicator> {
        let mut indicators = Vec::new();

        // Check for suspicious keywords
        let url_lower = url_info.original_url.to_lowercase();
        for keyword in &self.phishing_keywords {
            if url_lower.contains(keyword) {
                indicators.push(PhishingIndicator {
                    indicator_type: PhishingIndicatorType::SuspiciousKeywords,
                    description: format!("URL contains suspicious keyword: {keyword}"),
                    severity: ThreatLevel::Medium,
                });
            }
        }

        // Check for IP-based URLs
        if url_info.is_ip_based {
            indicators.push(PhishingIndicator {
                indicator_type: PhishingIndicatorType::IpAddress,
                description: "URL uses IP address instead of domain name".to_string(),
                severity: ThreatLevel::High,
            });
        }

        // Check for excessive subdomains
        let subdomain_count = url_info.parsed_url.domain.matches('.').count();
        if subdomain_count > 3 {
            indicators.push(PhishingIndicator {
                indicator_type: PhishingIndicatorType::ExcessiveSubdomains,
                description: format!("Excessive subdomains detected: {subdomain_count}"),
                severity: ThreatLevel::Medium,
            });
        }

        // Check for suspicious TLD
        if url_info.has_suspicious_tld {
            indicators.push(PhishingIndicator {
                indicator_type: PhishingIndicatorType::SuspiciousTld,
                description: "Domain uses suspicious top-level domain".to_string(),
                severity: ThreatLevel::Medium,
            });
        }

        // Check for URL obfuscation (excessive length, special characters)
        if url_info.url_length > 200 {
            indicators.push(PhishingIndicator {
                indicator_type: PhishingIndicatorType::UrlObfuscation,
                description: format!("Unusually long URL: {} characters", url_info.url_length),
                severity: ThreatLevel::Low,
            });
        }

        // Brand impersonation: a brand in the host name, or a look-alike of
        // one ("paypa1", "rnicrosoft"), on a site that isn't the brand's own.
        // Only the host is checked: a brand in the path ("github.com/paypal")
        // is ordinary.
        if let Some(indicator) = brand_impersonation(&url_info.parsed_url.domain) {
            indicators.push(indicator);
        }

        // A brand's sign-in page served as a file from cloud storage, or from
        // free hosting: the address belongs to a reputable provider, so the
        // domain checks above can't see it.
        if let Some(indicator) = super::phishing_pages::hosted_phishing_page(
            &url_info.parsed_url.domain,
            &url_info.parsed_url.path,
        ) {
            indicators.push(indicator);
        }

        indicators
    }

    /// Walk redirects without ever requesting a destination that fails the
    /// SSRF policy. `visited` contains only URLs that were actually requested.
    async fn inspect_redirects(&self, start: &Url) -> RedirectInspection {
        let mut visited = Vec::new();
        let mut current = start.clone();
        let mut denied = None;

        for _ in 0..=self.config.max_redirects {
            if visited
                .iter()
                .any(|seen: &String| seen == &current.to_string())
            {
                break;
            }
            match self.send_once(&current).await {
                Ok(response) => {
                    visited.push(current.to_string());
                    match redirect_target(&current, &response) {
                        Ok(Some(next)) => current = next,
                        Ok(None) => break,
                        Err(e) => {
                            let msg = e.to_string();
                            if is_fetch_refusal(&msg) {
                                denied = Some(msg);
                            } else {
                                warn!("Stopping redirect walk: {e}");
                            }
                            break;
                        }
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if is_fetch_refusal(&msg) {
                        denied = Some(msg);
                    } else {
                        warn!("Redirect check could not fetch {}: {e}", current);
                    }
                    break;
                }
            }
        }

        if visited.is_empty() {
            visited.push(start.to_string());
        }
        RedirectInspection { visited, denied }
    }

    /// One request with redirects disabled, proxies disabled, and DNS pinned to
    /// an address that was checked immediately beforehand.
    async fn send_once(&self, url: &Url) -> Result<reqwest::Response> {
        let endpoint = self.resolve_endpoint(url).await?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(self.config.timeout_seconds))
            .connect_timeout(Duration::from_secs(
                self.config.timeout_seconds.clamp(1, 10),
            ))
            .user_agent(&self.config.user_agent);
        // Literal IPs are not resolved by reqwest. Hostnames must be pinned so
        // a second lookup cannot swap in a private address (DNS rebinding).
        if matches!(url.host(), Some(Host::Domain(_))) {
            builder = builder.resolve(&endpoint.host, SocketAddr::new(endpoint.ip, endpoint.port));
        }
        let client = builder.build()?;
        client
            .get(endpoint.url.clone())
            .send()
            .await
            .map_err(|e| anyhow!("request to {} failed: {e}", endpoint.url))
    }

    /// Policy check, then DNS. Returns only after every resolved address is public.
    async fn resolve_endpoint(&self, url: &Url) -> Result<ResolvedEndpoint> {
        validate_url_policy(url)?;
        let host = url
            .host_str()
            .ok_or_else(|| refusal(url, "missing host"))?
            .trim_end_matches('.')
            .to_string();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| refusal(url, "missing port"))?;

        let ip = match url.host() {
            Some(Host::Ipv4(v4)) => IpAddr::V4(v4),
            Some(Host::Ipv6(v6)) => IpAddr::V6(v6),
            Some(Host::Domain(domain)) => self.resolve_domain(url, domain, port).await?,
            None => return Err(refusal(url, "missing host")),
        };
        if !is_public_ip(ip) {
            return Err(refusal(url, format!("{ip} is not a public address")));
        }
        Ok(ResolvedEndpoint {
            url: url.clone(),
            host,
            ip,
            port,
        })
    }

    async fn resolve_domain(&self, url: &Url, domain: &str, port: u16) -> Result<IpAddr> {
        let lookup = tokio::net::lookup_host((domain, port));
        let addrs = tokio::time::timeout(Duration::from_secs(self.config.timeout_seconds), lookup)
            .await
            .map_err(|_| anyhow!("DNS lookup timed out for {domain}"))?
            .map_err(|e| anyhow!("DNS lookup failed for {domain}: {e}"))?;
        let ips: Vec<IpAddr> = addrs.map(|addr| addr.ip()).collect();
        if ips.is_empty() {
            return Err(anyhow!("DNS lookup returned no addresses for {domain}"));
        }
        // Fail closed if any record is internal. A mixed answer is enough for
        // a rebinding or split-horizon trick to reach metadata or RFC1918.
        if let Some(bad) = ips.iter().find(|ip| !is_public_ip(**ip)) {
            return Err(refusal(
                url,
                format!("{domain} resolves to non-public address {bad}"),
            ));
        }
        Ok(ips[0])
    }

    /// Perform a real TLS handshake and report only facts taken from it.
    ///
    /// A blocked destination does not produce `is_valid: true` or a made-up
    /// issuer/expiry. Those fields are filled only after the peer certificate
    /// has been parsed.
    async fn check_ssl(&self, url: &Url) -> SslInfo {
        match self.inspect_tls(url).await {
            Ok(info) => info,
            Err(e) => ssl_not_checked(&e.to_string()),
        }
    }

    async fn inspect_tls(&self, url: &Url) -> Result<SslInfo> {
        if url.scheme() != "https" {
            return Err(anyhow!("TLS was not checked: URL is not https"));
        }
        let endpoint = self.resolve_endpoint(url).await?;
        let addr = SocketAddr::new(endpoint.ip, endpoint.port);
        let tcp = tokio::time::timeout(
            Duration::from_secs(self.config.timeout_seconds),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        .map_err(|_| anyhow!("TLS connection to {} timed out", endpoint.url))??;

        let connector = native_tls::TlsConnector::builder()
            .build()
            .map_err(|e| anyhow!("failed to build TLS connector: {e}"))?;
        let connector = tokio_native_tls::TlsConnector::from(connector);
        // `connect` verifies the certificate against `endpoint.host` using the
        // system trust store. Do not disable that check.
        let tls = connector
            .connect(&endpoint.host, tcp)
            .await
            .map_err(|e| anyhow!("TLS handshake failed: {e}"))?;

        let peer = tls
            .get_ref()
            .peer_certificate()
            .map_err(|e| anyhow!("failed to read peer certificate: {e}"))?
            .ok_or_else(|| anyhow!("TLS handshake completed without a peer certificate"))?;
        let der = peer
            .to_der()
            .map_err(|e| anyhow!("peer certificate could not be encoded: {e}"))?;
        match parse_certificate(&der).and_then(certificate_facts) {
            Ok(info) => Ok(info),
            Err(e) => Ok(SslInfo {
                has_ssl: true,
                is_valid: true,
                issuer: None,
                expiry_days: None,
                certificate_errors: vec![format!("peer certificate could not be parsed: {e}")],
            }),
        }
    }

    /// Download a submitted page so the engines scan its content, not its URL.
    pub async fn fetch_page(&self, raw_url: &str) -> Result<Vec<u8>> {
        let url = Url::parse(raw_url).map_err(|e| anyhow!("invalid URL {raw_url}: {e}"))?;
        validate_url_policy(&url)?;
        Ok(self.fetch_html(&url).await?.into_bytes())
    }

    /// Redirects are followed manually so each hop is policy-checked and
    /// DNS-pinned. The body is capped.
    async fn fetch_html(&self, url: &Url) -> Result<String> {
        Ok(self.fetch_final_page(url).await?.0)
    }

    /// The final page's body, and whether it is a page the URL model may see.
    async fn fetch_final_page(&self, url: &Url) -> Result<(String, bool)> {
        let mut current = url.clone();
        let mut seen = Vec::new();
        let mut final_response = None;

        for _ in 0..=self.config.max_redirects {
            if seen
                .iter()
                .any(|seen_url: &String| seen_url == &current.to_string())
            {
                return Err(anyhow!("redirect loop at {current}"));
            }
            seen.push(current.to_string());
            let response = self.send_once(&current).await?;
            match redirect_target(&current, &response)? {
                Some(next) => current = next,
                None => {
                    final_response = Some(response);
                    break;
                }
            }
        }

        let response = final_response.ok_or_else(|| anyhow!("too many redirects"))?;
        let model_page = is_model_page(
            response.status().as_u16(),
            response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        );
        Ok((
            read_body_limited(response, MAX_FETCH_BYTES).await?,
            model_page,
        ))
    }

    /// Fetch and analyze page content. Returns the page too, for the URL
    /// model, when it is one the model may see.
    async fn analyze_content(&self, url: &Url) -> Result<(ContentAnalysis, Option<String>)> {
        let (html, model_page) = self.fetch_final_page(url).await?;
        let html_lower = html.to_lowercase();

        let has_login_form = html_lower.contains("<form")
            && (html_lower.contains("login") || html_lower.contains("signin"));
        let has_password_field =
            html_lower.contains(r#"type="password""#) || html_lower.contains("type='password'");

        let external_links_count = html.matches("href=").count();

        let mut suspicious_scripts = Vec::new();
        if html_lower.contains("eval(") {
            suspicious_scripts.push("eval() usage detected".to_string());
        }
        if html_lower.contains("document.write") {
            suspicious_scripts.push("document.write usage detected".to_string());
        }

        // Extract title (simplified)
        let title = if let Some(start) = html.find("<title>") {
            html[start..]
                .find("</title>")
                .map(|end| html[start + 7..start + end].to_string())
        } else {
            None
        };

        let signals = super::phishing_pages::page_signals(&html, url.host_str().unwrap_or(""));

        Ok((
            ContentAnalysis {
                title,
                has_login_form,
                has_password_field,
                external_links_count,
                suspicious_scripts,
                signals,
            },
            model_page.then_some(html),
        ))
    }

    /// Load blocklist domains
    fn load_blocklist_domains() -> Vec<String> {
        vec![
            "malware.com".to_string(),
            "phishing.net".to_string(),
            "scam.site".to_string(),
        ]
    }

    /// Load blocklist keywords
    fn load_blocklist_keywords() -> Vec<String> {
        vec![
            "malware".to_string(),
            "phishing".to_string(),
            "scam".to_string(),
        ]
    }

    /// Load suspicious TLDs
    fn load_suspicious_tlds() -> Vec<String> {
        vec![
            ".tk".to_string(),
            ".ml".to_string(),
            ".ga".to_string(),
            ".cf".to_string(),
            ".gq".to_string(),
        ]
    }

    /// Load URL shortener domains
    fn load_url_shortener_domains() -> Vec<String> {
        vec![
            "bit.ly".to_string(),
            "tinyurl.com".to_string(),
            "goo.gl".to_string(),
            "t.co".to_string(),
        ]
    }

    /// Load trusted domains
    fn load_trusted_domains() -> Vec<String> {
        vec![
            "google.com".to_string(),
            "microsoft.com".to_string(),
            "amazon.com".to_string(),
            "github.com".to_string(),
        ]
    }

    /// Load phishing keywords
    fn load_phishing_keywords() -> Vec<String> {
        vec![
            "verify".to_string(),
            "account".to_string(),
            "suspended".to_string(),
            "confirm".to_string(),
            "update".to_string(),
            "secure".to_string(),
            "banking".to_string(),
        ]
    }
}

struct RedirectInspection {
    visited: Vec<String>,
    denied: Option<String>,
}

struct ResolvedEndpoint {
    url: Url,
    host: String,
    ip: IpAddr,
    port: u16,
}

/// The part of an email's link that lookup services are asked about: without
/// sign-in details, `?...` and `#...`, and cut to the site when the path holds
/// an email address (plain, percent-encoded or base64).
fn lookup_form(link: &Url) -> Url {
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    use base64::Engine;
    let mut asked = link.clone();
    asked.set_query(None);
    asked.set_fragment(None);
    // These fail only for addresses that can't hold sign-in details anyway.
    let _ = asked.set_username("");
    let _ = asked.set_password(None);
    // Twice, for addresses encoded twice.
    let path = percent_decoded(&percent_decoded(asked.path()));
    // Split where a path packs values together, such as a JWT's dots.
    let hidden = path
        .split(['/', '.', '=', ';', ',', '~', ':', '&'])
        .any(|part| {
            part.len() >= 8
                && [URL_SAFE_NO_PAD, STANDARD_NO_PAD].iter().any(|b| {
                    b.decode(part)
                        .is_ok_and(|d| holds_email(&String::from_utf8_lossy(&d)))
                })
        });
    if hidden || holds_email(&path) {
        asked.set_path("/");
    }
    asked
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(byte.unwrap_or(bytes[i]));
        i += if byte.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn holds_email(text: &str) -> bool {
    static EMAIL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"[\p{L}\p{N}._%+=\-]@[\p{L}\p{N}.\-]*[\p{L}\p{N}]\.\p{L}[\p{L}\p{N}\-]+")
            .unwrap()
    });
    EMAIL.is_match(text)
}

/// A finding when the site is reached without encryption (plain `http://`
/// that doesn't redirect to `https://`). Anything sent to it, including a
/// password, can be read or changed on the way. A password form on such a
/// page is High (suspicious); an unencrypted page alone is Medium, a warning
/// that doesn't make the site suspicious, since many harmless sites still
/// use plain HTTP.
fn unencrypted_finding(
    submitted: &Url,
    redirect_chain: &[String],
    content: &Option<ContentAnalysis>,
) -> Option<Finding> {
    let final_scheme = redirect_chain
        .last()
        .and_then(|u| Url::parse(u).ok())
        .map(|u| u.scheme().to_string())
        .unwrap_or_else(|| submitted.scheme().to_string());
    if final_scheme != "http" {
        return None;
    }
    let password_form = content
        .as_ref()
        .is_some_and(|c| c.has_login_form && c.has_password_field);
    Some(if password_form {
        Finding {
            finding_id: Uuid::new_v4(),
            category: FindingCategory::Suspicious,
            title: "Password form without encryption".to_string(),
            description: "The page asks for a password over plain HTTP, so it can be read on the way. Real login pages use HTTPS.".to_string(),
            severity: ThreatLevel::High,
            evidence: redirect_chain.to_vec(),
            recommendation: Some("Do not enter a password on this page".to_string()),
        }
    } else {
        Finding {
            finding_id: Uuid::new_v4(),
            category: FindingCategory::Suspicious,
            title: "Not encrypted (no HTTPS)".to_string(),
            description: "The site is served over plain HTTP. Anything sent to it can be read or changed on the way.".to_string(),
            severity: ThreatLevel::Medium,
            evidence: redirect_chain.to_vec(),
            recommendation: Some("Don't enter personal information on this site".to_string()),
        }
    })
}

/// A domain younger than this is "newly registered".
const NEW_DOMAIN_DAYS: i64 = 30;
/// Younger than this, it's a strong warning on its own.
const BRAND_NEW_DOMAIN_DAYS: i64 = 7;

/// Phishing sites mostly live on domains registered days before the attack.
/// Under a week counts as a strong (high) sign; under a month as one of the
/// medium signs that add up.
fn domain_age_finding(age: &super::url_reputation::DomainAge) -> Option<Finding> {
    let severity = if age.age_days < BRAND_NEW_DOMAIN_DAYS {
        ThreatLevel::High
    } else if age.age_days < NEW_DOMAIN_DAYS {
        ThreatLevel::Medium
    } else {
        return None;
    };
    let when = match age.age_days {
        0 => "today".to_string(),
        1 => "1 day ago".to_string(),
        n => format!("{n} days ago"),
    };
    Some(Finding {
        finding_id: Uuid::new_v4(),
        category: FindingCategory::Suspicious,
        title: "Newly registered domain".to_string(),
        description: format!("{} was registered {when}", age.domain),
        severity,
        evidence: vec![format!(
            "RDAP registration date: {}",
            age.registered.format("%Y-%m-%d")
        )],
        recommendation: Some(
            "New domains are common for phishing; check who runs it before trusting it".to_string(),
        ),
    })
}

fn push_denial(denials: &mut Vec<String>, reason: String) {
    if !denials.iter().any(|existing| existing == &reason) {
        denials.push(reason);
    }
}

/// `domain` is `listed` or a subdomain of it. A plain substring test would
/// treat `google.com.evil.example` as `google.com`.
/// Brands phishing kits copy most. Their own sites, under any country
/// domain (amazon.in, google.co.uk), are recognised by [`site_label`].
const IMPERSONATED_BRANDS: &[&str] = &[
    "paypal",
    "amazon",
    "google",
    "microsoft",
    "apple",
    "facebook",
    "instagram",
    "whatsapp",
    "netflix",
    "linkedin",
    "outlook",
    "office365",
    "dropbox",
    "adobe",
    "coinbase",
    "binance",
    "metamask",
    "steam",
    "xfinity",
    "comcast",
    "docusign",
    "sharepoint",
    "onedrive",
    "icloud",
    "yahoo",
    "wellsfargo",
    "bankofamerica",
    "americanexpress",
    "verizon",
    "fedex",
    "usps",
    "dhl",
    "chase",
];

/// The label that names the site: "paypal" for www.paypal.com, "amazon" for
/// amazon.co.uk. Handles the common two-part country suffixes.
fn site_label(host: &str) -> &str {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    let n = labels.len();
    if n < 2 {
        return labels.first().copied().unwrap_or("");
    }
    let two_part_suffix = n >= 3
        && labels[n - 1].len() == 2
        && matches!(
            labels[n - 2],
            "co" | "com" | "net" | "org" | "gov" | "ac" | "edu"
        );
    if two_part_suffix {
        labels[n - 3]
    } else {
        labels[n - 2]
    }
}

/// Undo the character swaps look-alike domains use (1→l, 0→o, rn→m, …).
fn unconfuse(host: &str) -> String {
    host.to_ascii_lowercase()
        .replace("rn", "m")
        .replace("vv", "w")
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | '|' => 'l',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            _ => c,
        })
        .collect()
}

/// The brands' own sites under other names, which contain the brand but are
/// genuine (login.microsoftonline.com, store.steampowered.com).
const BRAND_OWNED_SITES: &[&str] = &[
    "microsoftonline",
    "microsoftstore",
    "googleapis",
    "googleusercontent",
    "googlevideo",
    "googlesyndication",
    "googletagmanager",
    "paypalobjects",
    "amazonaws",
    "amazonpay",
    "amazonvideo",
    "facebookcorewwwi",
    "steampowered",
    "steamcommunity",
    "steamstatic",
    "adobelogin",
    "netflixtechblog",
    "wellsfargoadvisors",
    "xfinitymobile",
    "icloud-content",
    "comcastbusiness",
];

static POPULAR_DOMAINS: std::sync::LazyLock<std::collections::HashSet<&'static str>> =
    std::sync::LazyLock::new(|| {
        include_str!("data/popular_domains.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    });

/// Whether the host is, or is under, one of the most visited sites. Free
/// hosting domains aren't in the list, so `paypal-login.github.io` is not.
fn is_popular_site(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let mut rest = host;
    loop {
        if POPULAR_DOMAINS.contains(rest) {
            return true;
        }
        match rest.split_once('.') {
            Some((_, parent)) if parent.contains('.') => rest = parent,
            _ => return false,
        }
    }
}

/// A well-known site's own page: popular, and not storage or free hosting
/// where anyone can put a page.
pub(crate) fn is_well_known_site(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    super::phishing_pages::hosting_kind(&host).is_none() && is_popular_site(&host)
}

/// Brands that are also everyday words: they count only as a separate word
/// in the address ("apple-id.com"), not inside another ("rappler.com").
const WORD_BRANDS: &[&str] = &["apple", "steam", "chase", "dhl", "usps", "icloud"];

fn names_brand(host: &str, brand: &str) -> bool {
    if WORD_BRANDS.contains(&brand) {
        host.split(|c: char| !c.is_ascii_alphabetic())
            .any(|word| word == brand || word.strip_prefix(brand).is_some_and(|r| r == "id"))
    } else {
        host.contains(brand)
    }
}

fn brand_impersonation(host: &str) -> Option<PhishingIndicator> {
    let host = host.to_ascii_lowercase();
    // A brand's own top-level domain (dns.google, cloud.microsoft) or a site
    // millions visit daily is not impersonating anyone.
    let tld = host.rsplit('.').next().unwrap_or("");
    if IMPERSONATED_BRANDS.contains(&tld) || is_popular_site(&host) {
        return None;
    }
    let own_site = site_label(&host);
    let plain = unconfuse(&host);
    IMPERSONATED_BRANDS.iter().find_map(|brand| {
        if own_site == *brand || BRAND_OWNED_SITES.contains(&own_site) {
            return None;
        }
        let description = if names_brand(&host, brand) {
            format!("The address uses the name {brand}, but the site isn't {brand}'s own")
        } else if names_brand(&plain, brand) {
            format!("The address imitates {brand} with look-alike characters")
        } else {
            return None;
        };
        Some(PhishingIndicator {
            indicator_type: PhishingIndicatorType::BrandImpersonation,
            description,
            severity: ThreatLevel::High,
        })
    })
}

/// The first impersonated brand named in free text such as a URL path or a
/// page title ("SignintoXfinity.html", "Sign in to PayPal"). Everyday-word
/// brands must stand as their own word; look-alike spellings ("paypa1")
/// count for the longer brand names.
pub(crate) fn brand_named_in(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let plain = unconfuse(&compact);
    IMPERSONATED_BRANDS.iter().copied().find(|brand| {
        if WORD_BRANDS.contains(brand) {
            names_brand(&lower, brand)
        } else {
            compact.contains(brand) || (brand.len() >= 5 && plain.contains(brand))
        }
    })
}

/// Whether `host` is `brand`'s own site, or a big site that legitimately
/// shows other brands' sign-in (Microsoft's live.com). Shared hosting is
/// never a brand's own, however popular the provider.
fn is_brands_own_site(host: &str, brand: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if super::phishing_pages::hosting_kind(&host).is_some() {
        return false;
    }
    let label = site_label(&host);
    label == brand || BRAND_OWNED_SITES.contains(&label) || is_popular_site(&host)
}

/// Findings for a fetched page that asks for a password.
fn password_page_findings(
    host: &str,
    signals: &super::phishing_pages::PageSignals,
) -> Vec<super::phishing_pages::PageFinding> {
    super::phishing_pages::password_page_findings(
        signals,
        super::phishing_pages::hosting_kind(host),
        |brand| is_brands_own_site(host, brand),
    )
}

fn domain_matches(domain: &str, listed: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let listed = listed.trim_end_matches('.').to_ascii_lowercase();
    domain == listed || domain.ends_with(&format!(".{listed}"))
}

/// Turn one feed match into a finding. An exact URL or IOC match is malware;
/// a host that is merely serving malware elsewhere is suspicious, and is
/// skipped for trusted shared hosts (code hosting, file sharing).
fn threat_intel_finding(m: &ThreatIntelMatch, host_is_trusted: bool) -> Option<Finding> {
    let what = [m.malware.clone(), m.threat.clone()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
    let mut evidence = vec![format!("{} {}: {}", m.source, m.match_type, m.indicator)];
    if let Some(status) = &m.status {
        evidence.push(format!("Status: {status}"));
    }
    if let Some(c) = m.confidence {
        evidence.push(format!("Feed confidence: {c}%"));
    }
    if !m.tags.is_empty() {
        evidence.push(format!("Tags: {}", m.tags.join(", ")));
    }
    if let Some(r) = &m.reference {
        evidence.push(r.clone());
    }

    let (category, severity, title) = match (m.source.as_str(), m.match_type.as_str()) {
        ("URLhaus", "host") => {
            if host_is_trusted {
                return None;
            }
            (
                FindingCategory::Suspicious,
                ThreatLevel::High,
                "Host is serving malware (URLhaus)".to_string(),
            )
        }
        ("URLhaus", _) => {
            if m.status.as_deref() == Some("online") {
                (
                    FindingCategory::Malware,
                    ThreatLevel::Critical,
                    "URL listed on URLhaus as active malware".to_string(),
                )
            } else {
                (
                    FindingCategory::Suspicious,
                    ThreatLevel::Medium,
                    "URL previously listed on URLhaus (now offline)".to_string(),
                )
            }
        }
        _ => match m.confidence.unwrap_or(0) {
            75.. => (
                FindingCategory::Malware,
                ThreatLevel::Critical,
                format!("Known malicious indicator on {}", m.source),
            ),
            50..=74 => (
                FindingCategory::Malware,
                ThreatLevel::High,
                format!("Known malicious indicator on {}", m.source),
            ),
            _ => (
                FindingCategory::Suspicious,
                ThreatLevel::Medium,
                format!("Low-confidence indicator on {}", m.source),
            ),
        },
    };

    Some(Finding {
        finding_id: Uuid::new_v4(),
        category,
        title,
        description: if what.is_empty() {
            format!("{} reported {}", m.source, m.indicator)
        } else {
            format!("{} reported {} ({what})", m.source, m.indicator)
        },
        severity,
        evidence,
        recommendation: Some("Block this URL".to_string()),
    })
}

fn ssl_not_checked(reason: &str) -> SslInfo {
    SslInfo {
        has_ssl: false,
        is_valid: false,
        issuer: None,
        expiry_days: None,
        certificate_errors: vec![reason.to_string()],
    }
}

fn certificate_facts(parsed: super::url_policy::ParsedCertificate) -> Result<SslInfo> {
    let now = chrono::Utc::now().timestamp();
    let mut errors = Vec::new();
    if now < parsed.not_before {
        errors.push("certificate is not yet valid".to_string());
    }
    if now > parsed.not_after {
        errors.push("certificate is expired".to_string());
    }
    Ok(SslInfo {
        has_ssl: true,
        is_valid: errors.is_empty(),
        issuer: Some(parsed.issuer),
        expiry_days: Some((parsed.not_after - now) / 86_400),
        certificate_errors: errors,
    })
}

fn redirect_target(current: &Url, response: &reqwest::Response) -> Result<Option<Url>> {
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let Some(location) = response.headers().get(reqwest::header::LOCATION) else {
        return Ok(None);
    };
    let location = location
        .to_str()
        .map_err(|_| anyhow!("redirect Location is not valid UTF-8"))?;
    let next = current
        .join(location)
        .map_err(|e| anyhow!("invalid redirect Location: {e}"))?;
    validate_url_policy(&next)?;
    Ok(Some(next))
}

async fn read_body_limited(mut response: reqwest::Response, max_bytes: usize) -> Result<String> {
    let mut body = Vec::new();
    while body.len() < max_bytes {
        match response.chunk().await? {
            Some(chunk) => {
                let room = max_bytes - body.len();
                if chunk.len() > room {
                    body.extend_from_slice(&chunk[..room]);
                    break;
                }
                body.extend_from_slice(&chunk);
            }
            None => break,
        }
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(test)]
mod tests {
    use super::certificate_facts;
    use super::*;

    /// The URL model (ml/verdyx_ml) reads a copy of these lists. Only tests
    /// compile this, so the Docker build, whose context is `backend/`, never
    /// needs the file outside it.
    #[test]
    fn url_lists_json_matches_the_scanner() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../../../../ml/verdyx_ml/data/url_lists.json"))
                .expect("url_lists.json parses");
        let strings =
            |key: &str| -> Vec<String> { serde_json::from_value(json[key].clone()).expect(key) };
        let pairs = |key: &str| -> Vec<(String, String)> {
            serde_json::from_value(json[key].clone()).expect(key)
        };
        let owned = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let owned_pairs = |list: &[(&str, &str)]| {
            list.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect::<Vec<_>>()
        };
        assert_eq!(strings("impersonated_brands"), owned(IMPERSONATED_BRANDS));
        assert_eq!(strings("brand_owned_sites"), owned(BRAND_OWNED_SITES));
        assert_eq!(strings("word_brands"), owned(WORD_BRANDS));
        assert_eq!(
            pairs("storage_suffixes"),
            owned_pairs(super::super::phishing_pages::STORAGE_SUFFIXES)
        );
        assert_eq!(
            pairs("free_host_suffixes"),
            owned_pairs(super::super::phishing_pages::FREE_HOST_SUFFIXES)
        );
        assert_eq!(
            include_str!("../../../../ml/verdyx_ml/data/popular_domains.txt"),
            include_str!("data/popular_domains.txt"),
            "ml/verdyx_ml/data/popular_domains.txt must be a copy of the scanner's list"
        );
    }

    fn feed_match(source: &str, match_type: &str) -> ThreatIntelMatch {
        ThreatIntelMatch {
            source: source.to_string(),
            match_type: match_type.to_string(),
            indicator: "bad.example".to_string(),
            threat: Some("malware_download".to_string()),
            malware: None,
            status: None,
            confidence: None,
            tags: vec![],
            reference: None,
        }
    }

    #[test]
    fn domain_match_is_suffix_not_substring() {
        assert!(domain_matches("google.com", "google.com"));
        assert!(domain_matches("mail.google.com", "google.com"));
        assert!(domain_matches("Mail.Google.com.", "google.com"));
        assert!(!domain_matches("google.com.evil.example", "google.com"));
        assert!(!domain_matches("notgoogle.com", "google.com"));
    }

    #[test]
    fn feed_matches_map_to_findings() {
        let mut online = feed_match("URLhaus", "url");
        online.status = Some("online".to_string());
        let f = threat_intel_finding(&online, false).unwrap();
        assert!(matches!(f.category, FindingCategory::Malware));
        assert!(matches!(f.severity, ThreatLevel::Critical));

        let mut offline = feed_match("URLhaus", "url");
        offline.status = Some("offline".to_string());
        let f = threat_intel_finding(&offline, false).unwrap();
        assert!(matches!(f.category, FindingCategory::Suspicious));

        let host = feed_match("URLhaus", "host");
        assert!(
            threat_intel_finding(&host, true).is_none(),
            "trusted shared host"
        );
        assert!(matches!(
            threat_intel_finding(&host, false).unwrap().category,
            FindingCategory::Suspicious
        ));

        let mut ioc = feed_match("ThreatFox", "domain");
        ioc.confidence = Some(90);
        assert!(matches!(
            threat_intel_finding(&ioc, false).unwrap().severity,
            ThreatLevel::Critical
        ));
        ioc.confidence = Some(25);
        assert!(matches!(
            threat_intel_finding(&ioc, false).unwrap().category,
            FindingCategory::Suspicious
        ));
    }
    use crate::scanners::url_policy::{is_public_ip, parse_certificate, validate_url_policy};

    #[test]
    fn only_real_pages_are_shown_to_the_url_model() {
        assert!(is_model_page(200, Some("text/html; charset=utf-8")));
        assert!(is_model_page(200, Some("application/xhtml+xml")));
        assert!(is_model_page(200, Some("text/plain")));
        assert!(is_model_page(200, None));
        assert!(!is_model_page(200, Some("application/pdf")));
        assert!(!is_model_page(200, Some("application/octet-stream")));
        assert!(!is_model_page(404, Some("text/html")));
        assert!(!is_model_page(503, None));
    }

    #[test]
    fn the_url_model_is_told_the_final_url_and_the_redirects() {
        let chain = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            url_model_route(&chain(&["https://a.example/"])),
            (None, vec![])
        );
        assert_eq!(
            url_model_route(&chain(&[
                "https://a.example/",
                "https://b.example/",
                "https://c.example/x"
            ])),
            (
                Some("https://c.example/x".to_string()),
                chain(&["https://a.example/", "https://b.example/"])
            )
        );
        assert_eq!(url_model_route(&[]), (None, vec![]));
    }

    #[test]
    fn lookup_services_see_only_the_address() {
        for (link, want) in [
            (
                "https://u:p@a.example/reset/x?token=1#me",
                "https://a.example/reset/x",
            ),
            (
                "https://a.example:8443/pay.html",
                "https://a.example:8443/pay.html",
            ),
            (
                "https://a.example/u/ana@corp.example/x",
                "https://a.example/",
            ),
            (
                "https://a.example/u/ana%40corp.example",
                "https://a.example/",
            ),
            (
                "https://a.example/u/ana%2540corp.example",
                "https://a.example/",
            ),
            // ana@corp.example, base64, with and without padding
            (
                "https://a.example/c/YW5hQGNvcnAuZXhhbXBsZQ==",
                "https://a.example/",
            ),
            (
                "https://a.example/c/YW5hQGNvcnAuZXhhbXBsZQ",
                "https://a.example/",
            ),
            // {"email":"ana@corp.example"} inside a JWT, and after "id="
            (
                "https://a.example/c/eyJhbGciOiJub25lIn0.eyJlbWFpbCI6ImFuYUBjb3JwLmV4YW1wbGUifQ.sig",
                "https://a.example/",
            ),
            ("https://a.example/c;id=YW5hQGNvcnAuZXhhbXBsZQ", "https://a.example/"),
            ("https://a.example/@ana/post", "https://a.example/@ana/post"),
            (
                "https://a.example/c/c29tZXRoaW5nIGVsc2U",
                "https://a.example/c/c29tZXRoaW5nIGVsc2U",
            ),
        ] {
            assert_eq!(
                lookup_form(&Url::parse(link).unwrap()).as_str(),
                want,
                "{link}"
            );
        }
    }

    #[tokio::test]
    async fn an_emails_link_is_looked_up_but_never_opened() {
        use axum::{body::Bytes, routing::post, Json, Router};
        use std::sync::{Arc, Mutex};
        let asked: Arc<Mutex<Vec<String>>> = Default::default();
        let seen = asked.clone();
        let answer = move |body: Bytes| {
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&body).into_owned());
            async { Json(serde_json::json!({"query_status": "no_results"})) }
        };
        let router = Router::new().fallback(post(answer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let mut scanner = UrlScanner::new(UrlScannerConfig::default()).unwrap();
        scanner.reputation = None;
        scanner.abuse_ch = Some(AbuseChClient::with_endpoints("k", &api, &api).unwrap());
        // .example never resolves, so opening it would leave a failed TLS check.
        let link = "https://paypal-login.example/open?id=ana&u=1";
        let r = scanner.look_up(link).await.unwrap();
        assert!(r.ssl_info.is_none() && r.content_analysis.is_none());
        assert_eq!(r.redirect_chain, [link]);
        assert!(
            !r.phishing_indicators.is_empty(),
            "our own checks still run"
        );
        let http = scanner.look_up("http://a.example/x?y=1").await.unwrap();
        assert!(!http
            .base
            .findings
            .iter()
            .any(|f| f.title.contains("encrypt")));
        let asked = asked
            .lock()
            .unwrap()
            .join("\n")
            .replace("%3A", ":")
            .replace("%2F", "/");
        assert!(
            asked.contains("https://paypal-login.example/open"),
            "{asked}"
        );
        assert!(
            !asked.contains("ana") && !asked.contains("y=1") && !asked.contains("y%3D1"),
            "{asked}"
        );
        assert!(scanner
            .scan(link.as_bytes(), None)
            .await
            .unwrap()
            .ssl_info
            .is_some());
    }

    #[tokio::test]
    async fn a_blocked_url_is_never_sent_to_the_url_model() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let router = Router::new().route(
            "/v1/url/score",
            post(move || {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({"verdict": "malicious", "probability": 0.9}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let scanner = UrlScanner::new(UrlScannerConfig::default())
            .unwrap()
            .with_url_model(super::super::url_model::UrlModelClient::new(
                super::super::url_model::UrlModelConfig {
                    url: Some(format!("http://{addr}")),
                    timeout: Duration::from_secs(2),
                    token: None,
                    vote: crate::analyzers::pe_model_analyzer::VotePolicy::Auto,
                },
            ));
        let result = scanner.scan(b"http://10.0.0.1/login", None).await.unwrap();
        assert!(result.url_model.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_url_scanner_creation() {
        let config = UrlScannerConfig::default();
        let scanner = UrlScanner::new(config);
        assert!(scanner.is_ok());
    }

    #[tokio::test]
    async fn test_scan_malicious_url() {
        let scanner = UrlScanner::new(UrlScannerConfig::default()).unwrap();
        let url = b"http://malware.com/bad.exe";

        let result = scanner.scan(url, None).await;
        assert!(result.is_ok());

        let scan_result = result.unwrap();
        assert_eq!(
            scan_result.domain_reputation.category,
            DomainCategory::Malicious
        );
    }

    #[tokio::test]
    async fn test_scan_ip_based_url() {
        let scanner = UrlScanner::new(UrlScannerConfig::default()).unwrap();
        let url = b"http://192.168.1.1/login";

        let result = scanner.scan(url, None).await;
        assert!(result.is_ok());

        let scan_result = result.unwrap();
        assert!(scan_result.url_info.is_ip_based);
        assert!(!scan_result.phishing_indicators.is_empty());
    }

    #[test]
    fn test_url_parsing() {
        let scanner = UrlScanner::new(UrlScannerConfig::default()).unwrap();
        let parsed = Url::parse("https://example.com:8080/path?query=value#fragment").unwrap();
        let url_info = scanner.analyze_url(&parsed);

        assert_eq!(url_info.parsed_url.scheme, "https");
        assert_eq!(url_info.parsed_url.domain, "example.com");
        assert_eq!(url_info.parsed_url.path, "/path");
        assert_eq!(url_info.parsed_url.port, Some(8080));
    }

    /// The "URL checks" vote for an address, from the address alone (what is
    /// left when the page can't be loaded).
    pub(super) fn address_vote_for(url: &str) -> crate::models::analysis_result::ThreatVerdict {
        address_vote(url)
    }

    fn address_vote(url: &str) -> crate::models::analysis_result::ThreatVerdict {
        let scanner = UrlScanner::new(UrlScannerConfig::default()).unwrap();
        let parsed = Url::parse(url).unwrap();
        let info = scanner.analyze_url(&parsed);
        let mut findings: Vec<Finding> = scanner
            .check_phishing_patterns(&info, &parsed)
            .into_iter()
            .map(|i| Finding {
                finding_id: Uuid::new_v4(),
                category: FindingCategory::Suspicious,
                title: format!("Phishing indicator: {:?}", i.indicator_type),
                description: i.description,
                severity: i.severity,
                evidence: vec![],
                recommendation: None,
            })
            .collect();
        findings.extend(unencrypted_finding(&parsed, &[], &None));
        let refs: Vec<&Finding> = findings.iter().collect();
        crate::scanners::url_verdicts::checks_verdict(&refs).0
    }

    #[test]
    fn look_alike_and_misused_brand_names_are_caught() {
        use crate::models::analysis_result::ThreatVerdict::*;
        for url in [
            "http://paypa1-secure-login.verify-account-update.com/signin",
            "https://paypa1.com/login",
            "https://rnicrosoft-support.net/",
            "https://g00gle.co/accounts",
            "https://login.paypal.com.account-check.ru/",
            "https://appleid.apple.com.verify-id.info/",
            "https://netflix-billing-update.com/",
            "https://paypal-login.github.io/",
        ] {
            assert_eq!(address_vote(url), Suspicious, "{url}");
        }
    }

    #[test]
    fn sign_in_pages_stored_on_cloud_storage_are_malicious() {
        use crate::models::analysis_result::ThreatVerdict::*;
        for url in [
            // Reported on 2026-12-05; only VirusTotal caught it before.
            "https://f005.backblazeb2.com/file/limbyss/SignintoXfinity.html",
            "https://bucket.s3.amazonaws.com/Office365/login.html",
            "https://storage.googleapis.com/x/DocuSign-Invoice-Verify.html",
        ] {
            assert_eq!(address_vote(url), Malicious, "{url}");
        }
    }

    #[test]
    fn new_brands_are_recognised_without_catching_ordinary_words() {
        use crate::models::analysis_result::ThreatVerdict::*;
        for url in [
            "https://xfinity-account-verify.com/",
            "https://chase-online-secure.net/login",
            "https://dhl-parcel-tracking.info/",
        ] {
            assert_eq!(address_vote(url), Suspicious, "{url}");
        }
        for url in [
            "https://www.xfinity.com/login",
            "https://login.xfinity.com/",
            "https://www.chase.com/personal/online-banking",
            "https://purchase.example.com/",
            "https://www.dhl.com/in-en/home/tracking.html",
            "https://www.wellsfargoadvisors.com/",
            "https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go",
            "https://onedrive.live.com/login/",
            "https://docs.github.com/en/pages",
            "https://www.multicloud-consulting.example/",
            "https://portal.forticloud.example/login",
            "https://example.github.io/blog/",
        ] {
            assert_ne!(address_vote(url), Suspicious, "{url}");
            assert_ne!(address_vote(url), Malicious, "{url}");
        }
    }

    #[test]
    fn ordinary_addresses_stay_clean() {
        use crate::models::analysis_result::ThreatVerdict::*;
        for url in [
            "https://www.paypal.com/signin",
            "https://www.amazon.in/gp/your-account/order-history",
            "https://www.amazon.co.uk/ap/signin",
            "https://accounts.google.com/signin/v2/identifier",
            "https://myaccount.google.co.in/security",
            "https://login.microsoftonline.com/common/oauth2/authorize",
            "https://account.microsoft.com/account/manage",
            "https://github.com/paypal/paypal-checkout-components",
            "https://support.apple.com/en-in/HT204915",
            "https://www.netflix.com/youraccount",
            "https://onlinebanking.example-bank.com/secure/account/update",
            "https://www.hdfcbank.com/personal/verify-account",
            "https://example.com/",
            "http://neverssl.com/",
            "https://store.steampowered.com/account/",
            "https://www.linkedin.com/checkpoint/lg/login",
            "https://verdyx.dev/login",
        ] {
            assert_ne!(address_vote(url), Suspicious, "{url}");
            assert_ne!(address_vote(url), Malicious, "{url}");
        }
    }

    #[test]
    fn site_label_handles_country_suffixes() {
        assert_eq!(site_label("www.amazon.co.uk"), "amazon");
        assert_eq!(site_label("amazon.in"), "amazon");
        assert_eq!(site_label("login.paypal.com.evil.ru"), "evil");
        assert_eq!(site_label("localhost"), "localhost");
    }

    #[test]
    fn test_phishing_detection() {
        let scanner = UrlScanner::new(UrlScannerConfig::default()).unwrap();
        let parsed = Url::parse("http://paypal-verify.suspicious.tk/login").unwrap();
        let url_info = scanner.analyze_url(&parsed);
        let indicators = scanner.check_phishing_patterns(&url_info, &parsed);

        assert!(!indicators.is_empty());
        // Should detect suspicious TLD, keywords, and brand impersonation
        assert!(indicators
            .iter()
            .any(|i| matches!(i.indicator_type, PhishingIndicatorType::SuspiciousTld)));
    }

    #[test]
    fn rejects_private_link_local_and_metadata_destinations() {
        let blocked = [
            "http://127.0.0.1/",
            "http://10.1.2.3/",
            "http://192.168.1.1/login",
            "http://172.16.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://[fd00::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://instance-data.ec2.internal/",
            "file:///etc/passwd",
            "gopher://example.com/",
            "http://user:pass@example.com/",
            "http://localhost/",
            "http://printer.local/",
        ];
        for raw in blocked {
            let url = Url::parse(raw).unwrap();
            assert!(
                validate_url_policy(&url).is_err(),
                "{raw} should be refused"
            );
        }

        let allowed = Url::parse("https://example.com/path").unwrap();
        assert!(validate_url_policy(&allowed).is_ok());
    }

    #[test]
    fn redirect_to_metadata_is_rejected_before_fetch() {
        let current = Url::parse("https://example.com/start").unwrap();
        let metadata = current
            .join("http://169.254.169.254/latest/meta-data/")
            .unwrap();
        assert!(validate_url_policy(&metadata).is_err());

        let scheme_relative = current
            .join("//metadata.google.internal/computeMetadata/v1/")
            .unwrap();
        assert!(validate_url_policy(&scheme_relative).is_err());

        let relative = current.join("/still-here").unwrap();
        assert!(validate_url_policy(&relative).is_ok());
        assert_eq!(relative.host_str(), Some("example.com"));
    }

    #[test]
    fn decimal_ip_obfuscation_is_treated_as_the_address_it_encodes() {
        let url = Url::parse("http://2130706433/").unwrap();
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert!(validate_url_policy(&url).is_err());
    }

    #[tokio::test]
    async fn private_scan_does_not_connect_or_invent_tls_facts() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("https://127.0.0.1:{port}/latest/meta-data/");

        let scanner = UrlScanner::new(UrlScannerConfig {
            timeout_seconds: 2,
            ..UrlScannerConfig::default()
        })
        .unwrap();
        let result = scanner.scan(url.as_bytes(), None).await.unwrap();

        let accepted = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(accepted.is_err(), "scanner opened a connection to loopback");
        assert!(result
            .base
            .findings
            .iter()
            .any(|f| f.title == "Outbound fetch blocked"));

        let ssl = result.ssl_info.expect("https scan records an ssl result");
        assert!(!ssl.is_valid);
        assert!(ssl.issuer.is_none());
        assert!(ssl.expiry_days.is_none());
        // The denial message embeds the random port, so only check for the
        // old hardcoded issuer here; expiry is covered by `expiry_days` above.
        assert!(ssl
            .certificate_errors
            .iter()
            .all(|e| !e.contains("Let's Encrypt")));
    }

    #[test]
    fn certificate_facts_come_from_the_parsed_certificate() {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            assert!(body.len() < 128);
            out.push(body.len() as u8);
            out.extend_from_slice(body);
            out
        }

        let cn_oid = [0x55, 0x04, 0x03];
        let issuer = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(0x30, &[tlv(0x06, &cn_oid), tlv(0x0c, b"Test CA")].concat()),
            ),
        );
        let validity = tlv(
            0x30,
            &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"350101000000Z")].concat(),
        );
        let tbs = tlv(
            0x30,
            &[
                tlv(0x02, &[0x01]),
                tlv(0x30, &tlv(0x06, &cn_oid)),
                issuer,
                validity,
            ]
            .concat(),
        );
        let cert = tlv(0x30, &tbs);

        let info = certificate_facts(parse_certificate(&cert).unwrap()).unwrap();
        assert!(info.has_ssl);
        assert!(info.is_valid);
        assert_eq!(info.issuer.as_deref(), Some("CN=Test CA"));
        assert_ne!(info.expiry_days, Some(90));
        assert!(info.expiry_days.unwrap_or(0) > 90);
        assert!(info.certificate_errors.is_empty());
    }

    #[test]
    fn public_addresses_are_allowed() {
        assert!(is_public_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_public_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_ip("::ffff:10.0.0.1".parse().unwrap()));
    }
}

#[cfg(test)]
mod domain_age_tests {
    use super::*;
    use crate::scanners::url_reputation::DomainAge;

    fn aged(days: i64) -> DomainAge {
        DomainAge {
            domain: "example.com".to_string(),
            registered: chrono::Utc::now() - chrono::Duration::days(days),
            age_days: days,
        }
    }

    #[test]
    fn brand_new_is_high_new_is_medium_old_is_nothing() {
        let f = domain_age_finding(&aged(2)).unwrap();
        assert!(matches!(f.severity, ThreatLevel::High));
        assert_eq!(f.description, "example.com was registered 2 days ago");
        assert!(matches!(
            domain_age_finding(&aged(20)).unwrap().severity,
            ThreatLevel::Medium
        ));
        assert!(domain_age_finding(&aged(400)).is_none());
        assert_eq!(
            domain_age_finding(&aged(0)).unwrap().description,
            "example.com was registered today"
        );
    }
}

#[cfg(test)]
mod unencrypted_tests {
    use super::{unencrypted_finding, ContentAnalysis, ThreatLevel};
    use url::Url;

    fn page(password: bool) -> Option<ContentAnalysis> {
        Some(ContentAnalysis {
            title: None,
            has_login_form: password,
            has_password_field: password,
            external_links_count: 0,
            suspicious_scripts: vec![],
            signals: Default::default(),
        })
    }

    #[test]
    fn plain_http_is_a_warning() {
        let u = Url::parse("http://neverssl.com").unwrap();
        let f = unencrypted_finding(&u, &["http://neverssl.com".into()], &page(false)).unwrap();
        assert_eq!(f.title, "Not encrypted (no HTTPS)");
        assert!(matches!(f.severity, ThreatLevel::Medium));
    }

    #[test]
    fn a_password_form_over_http_is_suspicious() {
        let u = Url::parse("http://login.example").unwrap();
        let f = unencrypted_finding(&u, &["http://login.example".into()], &page(true)).unwrap();
        assert!(matches!(f.severity, ThreatLevel::High));
    }

    #[test]
    fn http_that_redirects_to_https_is_fine() {
        let u = Url::parse("http://example.com").unwrap();
        let chain = vec!["http://example.com".into(), "https://example.com/".into()];
        assert!(unencrypted_finding(&u, &chain, &page(true)).is_none());
        let s = Url::parse("https://example.com").unwrap();
        assert!(unencrypted_finding(&s, &["https://example.com".into()], &page(false)).is_none());
    }
}

#[cfg(test)]
mod corpus_tests {
    /// Address-only verdicts for a list of URLs, one per line:
    /// `VERDYX_URL_LIST=urls.txt cargo test -p analysis-engine --lib url_corpus -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn url_corpus() {
        let Ok(path) = std::env::var("VERDYX_URL_LIST") else {
            return;
        };
        let text = std::fs::read_to_string(path).unwrap();
        let mut counts = std::collections::BTreeMap::new();
        let mut hosted = 0;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if url::Url::parse(line).is_err() {
                continue;
            }
            let verdict = format!("{:?}", super::tests::address_vote_for(line));
            *counts.entry(verdict.clone()).or_insert(0) += 1;
            let u = url::Url::parse(line).unwrap();
            if let Some(i) = super::super::phishing_pages::hosted_phishing_page(
                u.host_str().unwrap_or(""),
                u.path(),
            ) {
                hosted += 1;
                if std::env::var("VERDYX_URL_VERBOSE").is_ok() {
                    println!("{:?} {verdict} {line}", i.severity);
                }
            }
        }
        println!("verdicts: {counts:?}; storage/free-host rule fired on {hosted}");
    }
}

#[cfg(test)]
mod page_corpus_tests {
    /// Full content findings, with the real own-site rule, over saved pages.
    /// `VERDYX_LEGIT_DIR` holds HTML files and an `index.txt` of
    /// "<file> <host>" lines. Prints every page that would be flagged.
    #[test]
    #[ignore]
    fn legit_page_corpus() {
        let Ok(dir) = std::env::var("VERDYX_LEGIT_DIR") else {
            return;
        };
        let index = std::fs::read_to_string(format!("{dir}/index.txt")).unwrap();
        let (mut pages, mut flagged) = (0, 0);
        for line in index.lines() {
            let Some((file, host)) = line.split_once(' ') else {
                continue;
            };
            let Ok(bytes) = std::fs::read(format!("{dir}/{file}")) else {
                continue;
            };
            let html = String::from_utf8_lossy(&bytes);
            pages += 1;
            let signals = super::super::phishing_pages::page_signals(&html, host);
            let found = super::password_page_findings(host, &signals);
            if !found.is_empty() {
                flagged += 1;
                println!(
                    "FLAGGED {file} {host}: {:?}",
                    found.iter().map(|f| &f.1).collect::<Vec<_>>()
                );
            } else {
                println!(
                    "ok {file} {host} brand={:?} foreign={:?}",
                    signals.presents_as, signals.foreign_form_hosts
                );
            }
        }
        println!("{pages} pages, {flagged} flagged");
    }
}
