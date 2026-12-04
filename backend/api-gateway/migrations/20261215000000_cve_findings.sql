-- One more kind of finding: software versions with published vulnerabilities
-- (CVEs), only ever possible matches. See docs/design/cve-enrichment.md.
-- 20261212000000 to 20261214000000 are kept for the TLS, GitHub and asset
-- relationship work, which widens this check too.

ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_kind_check;
ALTER TABLE findings ADD CONSTRAINT findings_kind_check
    CHECK (kind IN ('subdomain_takeover', 'exposed_key', 'email_spoofing', 'exposed_file',
                    'tls_certificate', 'vulnerable_component'));
