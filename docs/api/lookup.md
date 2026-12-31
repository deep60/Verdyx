# Scan lookup

Has this file or link already been scanned? Playbooks can ask before they scan. A lookup starts nothing and uses no scan quota.

## `POST /api/v1/submissions/lookup`

Needs a signed-in user or an API key with the `read` scope. Send one of `sha256` or `url`:

```bash
curl -X POST https://api.verdyx.dev/api/v1/submissions/lookup \
  -H "X-API-Key: $VERDYX_API_KEY" -H "Content-Type: application/json" \
  -d '{"sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}'
```

```json
{
  "found": true,
  "scan": {
    "submissionId": "…",
    "type": "file",
    "sha256": "275a…",
    "url": null,
    "filename": "invoice.exe",
    "status": "completed",
    "verdict": "malicious",
    "explanation": "…",
    "maliciousVotes": 3,
    "suspiciousVotes": 0,
    "cleanVotes": 2,
    "totalVotes": 5,
    "createdAt": "2026-12-20T09:12:44Z",
    "reportUrl": "https://verdyx.dev/analysis/…"
  }
}
```

- The scan is the newest completed one, or the newest of any status if none has completed. `verdict` is `unknown` until a scan completes.
- `{"found": false, "scan": null}` means there's no such scan you can open. It's the same answer whether nobody has scanned it or somebody else has.
- It covers the scans [similarity search](similarity.md#who-sees-what) does: your own, your teams', and scans posted with a bounty. A team key covers only its team's.
- Only SHA-256 is stored. An MD5, a SHA-1 or a malformed link gets a 400.
- Links match as text, so `https://a.example/x` and `https://a.example/x/` are different. A bare host matches with or without its slash.
- It's a POST so that links, which may hold personal data, stay out of request logs.
