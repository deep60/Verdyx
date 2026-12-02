-- Two more kinds of finding: email spoofing gaps (SPF and DMARC) and files
-- exposed on verified domains (.git, .env). See docs/design/coverage.md.

ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_kind_check;
ALTER TABLE findings ADD CONSTRAINT findings_kind_check
    CHECK (kind IN ('subdomain_takeover', 'exposed_key', 'email_spoofing', 'exposed_file'));
