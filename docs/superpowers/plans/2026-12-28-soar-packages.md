# SOAR packages plan

**Spec:** `docs/superpowers/specs/2026-12-28-soar-packages-design.md`. Executed inline, tests first, one independent review at the end.

1. **Lookup endpoint.** `handlers/lookup.rs`, route, `read` scope for the POST, database test for visibility.
2. **Test API.** `integrations/tests/fake_api.py`: submit, poll, consensus, lookup, 401, 429.
3. **XSOAR.** Commands `test-module`, `file`, `url`, `verdyx-file-scan`, `verdyx-url-scan`, `verdyx-scan-get`.
4. **Splunk SOAR.** Actions `test connectivity`, `file reputation`, `url reputation`, `detonate file`, `detonate url`, `get report`.
5. **Tines.** Webhook → lookup or scan → wait → check → result, with a bounded wait.
6. **Build, CI, guides.** `integrations/build.py [--check]`, workflow `integrations.yml`, `docs/integrations/{tines,xsoar,splunk-soar}.md`, API docs.

**Review focus:** a non-finished or failed scan scored as clean; the key leaking into errors; a filename with quotes or non-ASCII; MD5 passed to a SHA-256 lookup; another customer's scan being detectable.
