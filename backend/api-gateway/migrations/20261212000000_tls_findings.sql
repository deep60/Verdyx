-- TLS certificate issues on the served certificate (handlers/tls.rs).
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_kind_check;
ALTER TABLE findings ADD CONSTRAINT findings_kind_check
    CHECK (kind IN ('subdomain_takeover', 'exposed_key', 'email_spoofing', 'exposed_file',
                    'tls_certificate'));
