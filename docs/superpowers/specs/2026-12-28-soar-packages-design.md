# SOAR packages: Tines, Cortex XSOAR and Splunk SOAR

Approved 2026-12-28. Lets a security team's playbooks scan with Verdyx and act on the verdict.

## Goals

The same steps on all three platforms: test the connection, scan a file (or `.eml`), scan a link, get a result by scan ID, and check whether a SHA-256 or link was already scanned.

Not goals: marketplace listings (they need vendor accounts), polling Verdyx for incidents (webhooks do that), and MD5 or SHA-1 lookups (we store only SHA-256).

## Approaches

1. **Packages that call the API directly (chosen).** Nothing extra to install inside the platform.
2. Build on the Python SDK. Less code, but customers would install and update a dependency inside each platform.
3. A written guide only. Every customer would build the steps.

## API: `POST /api/v1/submissions/lookup`

Body: exactly one of `{"sha256": "…"}` or `{"url": "…"}`.

- A POST, so a link that may hold personal data never lands in a request log. It changes nothing, so the `read` scope is enough and it costs no scan quota.
- Needs a signed-in caller. Searches only uploads the caller may open, with the same condition similarity search uses. Signed-out uploads and scans shared by link are never listed.
- Answers the newest **completed** scan, or the newest of any status if none completed: `{"found": true, "scan": {...}}`. Otherwise `{"found": false, "scan": null}`, the same whether nobody scanned it or somebody else did.
- Links match as text, apart from what a URL parser treats as equal (host case, a missing `/` after the host).

## Packages

In `integrations/`, with downloads in `integrations/packages/`:

- `xsoar/`: `verdyx.py` and `verdyx.yml`, joined into one uploadable `integration-Verdyx.yml`. Reputation: malicious 3, suspicious 2, clean 1, no result 0. Default reliability C.
- `splunk-soar/`: manifest and connector, packed as `verdyx-splunk-soar.tgz`.
- `tines/`: one story file.

Rules for all:

- The API key goes in the platform's credential store, never in a package or a log.
- A scan that failed, hasn't finished, or got no votes is **unknown**, never clean.
- Reputation commands never start a scan.
- Uploads aren't retried, since a retry after a lost answer could scan twice. Reads are.
- Certificates are checked by default.

## Testing

A stand-in API in CI drives the XSOAR and Splunk code against stubs of each platform's modules. The Tines story is checked for structure. None of this proves a package imports: that needs a real tenant of each, and the guides say so until it's done.
