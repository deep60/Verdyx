# Verdyx API Guide

This guide documents the currently implemented API gateway surface at `backend/api-gateway`.

## Base URLs

- Local: `http://localhost:8080/api/v1`
- Production: `https://api.verdyx.dev/api/v1`

## Clients

Rather than calling the routes by hand, you can use:

- **The `verdyx` command and JavaScript/TypeScript SDK**: [`sdk/typescript`](../sdk/typescript)
- **The Python SDK**: [`sdk/python`](../sdk/python)
- **The GitHub Action**: [`action`](../action)
- **Webhooks**, to have results pushed to you: [webhooks.md](api/webhooks.md)
- **Splunk and Microsoft Sentinel**, to send events into your SIEM: [splunk.md](integrations/splunk.md), [sentinel.md](integrations/sentinel.md)
- **Slack and Microsoft Teams**, to post bad results to a channel: [slack.md](integrations/slack.md), [teams.md](integrations/teams.md)
- **Similarity search**, to find variants of a file by fuzzy hash: [similarity.md](api/similarity.md)
- **Privacy**, where files go and who can open a report: [privacy.md](privacy.md)
- **Single sign-on and provisioning** with Okta, Microsoft Entra ID and other identity providers: [sso.md](integrations/sso.md)
- **Email scanning**, of attachments and links, including a phishing-report mailbox: [email.md](integrations/email.md)
- **Cloud storage scanning** of Amazon S3, Cloudflare R2 and Google Cloud Storage buckets: [cloud-storage.md](integrations/cloud-storage.md)
- **Plans and quotas**, the limits per plan and how to see usage: [plans.md](plans.md)

They all scan the same way:
1. `POST /submissions/file`, a multipart form with `file`, or `url` for a URL, plus optional `description`, `organizationId` and `priority`. An email can also be sent raw, as the body of `POST /submissions/email`.
2. Poll `GET /submissions/{id}` until `analysisStatus` is `completed` or `failed`.
3. Read the verdict from `GET /submissions/{id}/consensus` and each engine's result from `GET /submissions/{id}/analyses`.

## Authentication

Most write routes require authentication: a session token from sign-in, or an API key.

```http
Authorization: Bearer <session token or API key>
X-API-Key: vdx_…
```

### API keys

Create keys on your profile page (**API keys** tab) or with `POST /auth/api-key` while signed in:

```json
{ "name": "SOC pipeline", "scopes": ["read", "scan"], "expires_in_days": 90 }
```

The response holds the key (`vdx_` plus 64 hex characters) once; only its SHA-256 is stored. `scopes` defaults to `["read", "scan"]`, and `expires_in_days` (1–365) is optional. An account can hold 10 active keys; a request for an eleventh returns `409`.

| Scope | Allows |
|---|---|
| `read` | GET requests |
| `scan` | Submitting files and URLs, starting analyses, and findings scans of sites (`POST /findings/scan`) |
| `write` | Other changes: webhooks, bounties, votes |

A key acts as its owner, never as an admin. Whatever its scopes, it can't sign in, create, list or revoke keys, change or delete the account, manage teams, or move funds: those need a signed-in session. An unknown, revoked or expired key gets `401`; a request outside its scopes gets `403` with the reason.

List keys with `GET /users/me/api-keys` (name, prefix, scopes, created, last used, expiry) and revoke one with `DELETE /users/me/api-keys/{id}`.

### Auth Endpoints

- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/logout`
- `POST /auth/refresh`
- `POST /auth/verify`
- `POST /auth/verify-email`
- `POST /auth/forgot-password`
- `POST /auth/reset-password`
- `POST /auth/api-key`
- `POST /auth/wallet/connect`
- `POST /auth/wallet/disconnect`

## Health and Readiness

- `GET /health/`
- `GET /health/ready`
- `GET /health/live`
- `GET /health/metrics`

## Bounty Routes

Bounties live on the BountyManager contract. People post, stake on, resolve
and withdraw from them in their own wallets on the website; the server holds
no signing key and sends no transactions. `GET /chain/bounties` lists the
indexed bounties for a file or URL (see [Bounties on a file or URL](#bounties-on-a-file-or-url)).

These older routes read the off-chain bounty records from before the
marketplace moved on-chain. They are read-only:

- `GET /bounties`
- `GET /bounties/:bounty_id`
- `GET /bounties/:bounty_id/stats`
- `GET /bounties/active`
- `GET /bounties/completed`

## Analysis Routes

- `GET /analysis`
- `GET /analysis/:analysis_id`
- `GET /analysis/:analysis_id/details`
- `GET /analysis/stats`
- `GET /analysis/by-bounty/:bounty_id`
- `GET /analysis/by-hash/:file_hash`
- `POST /analysis/submit`
- `POST /analysis/:analysis_id/dispute`
- `GET /analysis/web-intel?url=…`: website checks (DNS, mail, TLS, headers, ports, WHOIS, the page). `securityGrade` is the site's A–F security grade with a fix for each finding, and `attackSurface` is how much there is to test and where to start; see [design/site-grade.md](design/site-grade.md).
- `GET /analysis/web-recon?url=…`: recon for bug bounty work, from public sources:
  - `subdomains`: from certificate transparency logs (Cert Spotter, with crt.sh as a backup); the first 150 are resolved, each with `status` `live`, `no-address`, `nxdomain`, `error` or `unchecked`, and any CNAME.
  - `takeovers.candidates`: a CNAME to a service such as GitHub Pages, Heroku or S3 where nothing is claimed, with `level` `likely` or `check` and the evidence.
  - `archivedUrls`: URLs from the Wayback Machine and AlienVault OTX, sorted into `withParams`, `paramNames`, `interestingPaths`, `interestingFiles`, `javascriptFiles` and `all`.
  - `javascript`: `endpoints` found in the page and up to 8 of the site's own scripts, and `exposedKeys` (masked).

  A source that couldn't be reached has `available: false` and an `error`, so a failure is never reported as "nothing found". Results are cached for six hours per domain. Both routes share the site-check rate limit, and neither will connect to a private or internal address.

## Reputation Routes

- `GET /reputation/leaderboard`
- `GET /reputation/leaderboard/top`
- `GET /reputation/user/:user_id`
- `GET /reputation/badges`
- `GET /reputation/history/:user_id`
- `POST /reputation/claim-badge`

## Teams

A team shares scans and API keys between people. Each member has one role:

| Role | See team scans | Scan into the team | Invite, remove, change roles, team keys, rename | Delete the team |
|---|:-:|:-:|:-:|:-:|
| `owner` | ✓ | ✓ | ✓ | ✓ |
| `admin` | ✓ | ✓ | ✓ (not owners; can't make owners) | |
| `member` | ✓ | ✓ | | |
| `viewer` | ✓ | | | |

A team always keeps an owner: its last owner can't leave or step down. Someone can own up to 5 teams, and a team holds as many members and open invitations as its plan allows (50 on Free; see [plans.md](plans.md)). A team you aren't in answers `404`.

| Request | Who | What |
|---|---|---|
| `GET /orgs` | anyone | Your teams, with your role |
| `POST /orgs` `{"name"}` | anyone | Create a team; you become its owner |
| `GET /orgs/{id}` | members | The team and its members; owners and admins also see open invitations |
| `PATCH /orgs/{id}` `{"name"}` | owner, admin | Rename |
| `DELETE /orgs/{id}` | owner | Delete the team for good, with its scans, their results and files, keys and invitations. Scans with an open bounty posted by the uploader or a team member are kept and go back to the uploader |
| `PUT /orgs/{id}/two-factor` | owner, admin | `{"required": true}`: require two-factor sign-in. `409` unless you meet the rule yourself. Members without it get `404` from the team until they set it up; `GET /orgs` lists the team with `locked: true` |
| `GET /orgs/{id}/deletion` | owner | What deleting would do: `scans` deleted, `bountyScans` kept |
| `PATCH /orgs/{id}/members/{user_id}` `{"role"}` | owner, admin | Change a role |
| `DELETE /orgs/{id}/members/{user_id}` | owner, admin, or yourself | Remove someone, or leave |
| `POST /orgs/{id}/invitations` `{"email","role"}` | owner, admin | Invite. Returns `code` once; the website link is `/teams?invite=<code>`. Valid 7 days |
| `DELETE /orgs/{id}/invitations/{invitation_id}` | owner, admin | Withdraw an invitation |
| `GET /invitations` | anyone | Open invitations to your address |
| `POST /invitations/accept` `{"code"}` or `{"id"}` | the invitee | Join. Only works signed in with the invited address; accepting by `id` also needs a verified address |
| `DELETE /invitations/{invitation_id}` | the invitee | Decline |
| `GET`, `POST /orgs/{id}/api-keys`, `DELETE /orgs/{id}/api-keys/{key_id}` | owner, admin | Team keys (same body as personal keys; as many active as the team's plan allows, 10 on Free) |

**Team scans.** Add the form field `organizationId=<team id>` to `POST /submissions/file` to save a scan to a team (owners, admins and members). Everyone in the team can then read it and its results. `GET /submissions?organization=<team id>` lists the team's scans.

**Team keys** act for the team: their scans are always saved to it, `GET /submissions` lists the team's scans, and they can read only the team's scans. They may use only `/submissions`, `/engines` and `/health`. A team key stops working when the admin who made it leaves the team or stops being an owner or admin.

When someone deletes their account, the scans they saved to teams stay with the teams. A team they alone owned passes to its longest-standing admin (or member, then viewer), or is deleted if nobody else is in it.

## Audit log

Verdyx records who did what, when and from where. Rows can't be changed, and they are deleted after 12 months (`AUDIT_RETENTION_DAYS`, default 365, minimum 30).

| Request | Who | Shows |
|---|---|---|
| `GET /users/me/audit` | you (a session, or a personal key with `read`) | What you did, and what happened to your account: failed sign-ins, reset requests, role changes made to you. Includes IP address and browser. |
| `GET /orgs/{id}/audit` | team owners and admins | Everything done in the team, including by team keys. No IP addresses or browsers. |

Both take:
- `limit`: default 50, at most 200;
- `before`: the `nextBefore` from the previous page;
- `action`: a prefix such as `team.member` (lowercase letters, dots and underscores only);
- `format=csv`: up to 10,000 events. Fields are quoted, and values starting with `=`, `+`, `-` or `@` are prefixed with `'` so spreadsheets don't run them as formulas.

```json
{
  "events": [
    {
      "id": 812, "occurredAt": "2026-11-17T10:04:00Z", "action": "team.member.role_changed",
      "actor": {"id": "…", "username": "ana"}, "via": "session", "apiKeyId": null, "teamId": "…",
      "subject": {"id": "…", "username": "ben"}, "targetType": null, "targetId": null,
      "details": {"from": "member", "to": "viewer"}
    }
  ],
  "nextBefore": 790
}
```

`via` is `session` or `api_key`. A deleted account appears as `deleted_<id>`.

| Action | Recorded when |
|---|---|
| `auth.register`, `auth.login` | an account is created, a sign-in succeeds (`details.method`: `password`, `google`, `github`; `details.twoFactor`: `code` or `recovery` when two-factor was used) |
| `auth.login_failed` | a wrong password or two-factor code for an existing account (no actor; `subject` is the account; `details.reason`: `invalid_two_factor` for a wrong code). Unknown addresses aren't recorded |
| `auth.password_reset_requested` | a reset link was asked for an existing account |
| `account.updated`, `account.deleted` | profile changes (`details.fields`), account deletion |
| `account.two_factor_enabled`, `account.two_factor_disabled` | two-factor sign-in turned on or off (`details.used`: `code` or `recovery`) |
| `account.recovery_codes_regenerated` | new recovery codes were made |
| `account.two_factor_reset` | a Verdyx administrator turned someone's two-factor off (actor is the admin, `subject` the person) |
| `team.two_factor_changed` | the team started or stopped requiring two-factor sign-in (`details.required`) |
| `api_key.created`, `api_key.revoked` | personal keys (`details`: name, scopes, prefix; never the key) |
| `team.created`, `team.renamed`, `team.deleted` | |
| `team.member.role_changed`, `team.member.removed`, `team.member.left` | `subject` is the member |
| `team.invitation.sent`, `.withdrawn`, `.accepted`, `.declined` | |
| `team.api_key.created`, `team.api_key.revoked` | |
| `account.retention_changed`, `team.retention_changed`, `account.exported`, `team.exported` | |
| `retrohunt.started` | a hunt was queued (`details.rules`) |
| `livehunt.created`, `livehunt.updated`, `livehunt.deleted` | a live hunt was saved (`details.rules`), turned on or off or edited (`details.enabled`, `details.ruleChanged`), or removed |
| `scan.deleted`, `scan.expired` | deleted by hand, or by retention (`via: system`, `details.count`) |
| `team.mailbox_changed`, `team.mailbox_rotated` | the phishing mailbox was turned on or off (`details.enabled`, `details.replies`), or got a new address |
| `scan.created` | a signed-in scan (`targetId` is the submission; `teamId` when saved to a team), or an email reported to the phishing mailbox (`via: system`, `details.reported`, `details.senderVerified`; the reporter is only in the mailbox, which forgets them with the scan) |

## Your data

| Request | Who | What |
|---|---|---|
| `GET /users/me/retention` | you | Your scan retention (`scanRetentionDays`: null or 30/90/180/365), plus the platform rules (`sampleRetentionDays`, `guestScanRetentionDays`) |
| `PUT /users/me/retention` `{"scanRetentionDays": 90}` | you | Delete your own scans after that many days; `null` keeps them |
| `PUT /orgs/{id}/retention` `{"scanRetentionDays": 30}` | team owners, admins | The same for the team's scans (shown as `scanRetentionDays` in `GET /orgs/{id}`) |
| `DELETE /submissions/{id}` | the scan's maker, or an owner or admin of its team | Delete a scan, its results and its file. `409` if it carries a bounty. API keys need `write` |
| `GET /orgs/{id}/export` | team owners, admins (sessions only) | A JSON download of the team: scans and results, members, settings, issues, alerts and the latest 10,000 activity events. No uploaded files, secrets or IP addresses |
| `GET /users/me/export` | you (sessions only) | A JSON download of your account, scans and results, keys (never the keys themselves), teams, webhooks and activity |

A scan whose file was deleted by retention has `filePurgedAt`. Running it again answers `409`. See [docs/operations/retention.md](operations/retention.md) for the rules.

## Retrohunt

Run a YARA rule over past uploads, on the server with real YARA (the analysis engine must be built with `--features yara-engine`, as the production image is).

| Request | What |
|---|---|
| `POST /retrohunts` `{"rule": "...", "teamId": null}` | Queue a hunt over your own uploads, or a team's (`teamId`, any member). `201` with the job id. One hunt at a time (`409`), 20 a day (`429`) |
| `GET /retrohunts` | Your last 50 hunts: status, progress (`filesTotal`, `filesScanned`, `filesFailed`), `matches`, `ruleNames` |
| `GET /retrohunts/{id}` | One hunt with its rule and `results`: each matching scan (`submissionId`, file name or URL, SHA-256) and the rules that matched. Scans you can no longer see are left out |
| `DELETE /retrohunts/{id}` | Cancel a queued or running hunt, or remove a finished one |

Rules are checked before they're queued:
- at most 64 KB and 50 rules;
- no `include`, which the compiler also refuses;
- `import` only of `pe`, `elf`, `math`, `hash`, `dotnet`, `time` and `string`.

A rule that doesn't compile ends as `failed`, with the compiler's message.

Each file gets 10 seconds. A hunt covers at most 5,000 files and runs for at most 15 minutes. Only stored files are searched, and those are kept for 30 days. API keys need the `scan` scope; team keys can't hunt.

## Live hunts

Save a YARA rule to run, with real YARA, on every new upload in its scope, and see each file it matches. Each hunt covers either:
- your own uploads, or
- a team's uploads (`teamId`), for as long as you're a member.

Rules follow the same rules as retrohunt.

| Request | What |
|---|---|
| `POST /livehunts` `{"name": "...", "rule": "...", "teamId": null}` | Save a hunt. `201` with the hunt. Up to 10 turned on (`409`) and 25 in all |
| `GET /livehunts` | Your hunts: `enabled`, `matches`, `unseen`, `lastMatchAt`, `lastError`, `ruleNames` |
| `GET /livehunts/{id}` | One hunt with its `rule` and latest 200 `results`. Each result has `submissionId`, file name or URL, SHA-256, the rules that matched, `matchedAt`, `seen` and `isMalicious`. Scans you can no longer see are left out |
| `PATCH /livehunts/{id}` `{"name"?, "rule"?, "enabled"?}` | Rename, replace the rule or turn the hunt on or off. A new rule clears `lastError` |
| `POST /livehunts/{id}/seen` | Mark its matches as seen |
| `DELETE /livehunts/{id}` | Remove it and its matches |

How hunts run:
- **When:** after each uploaded file or email (not URL pages) is loaded, before the other engines run.
- **Time limits:** each hunt gets 5 seconds per file, and all hunts together get 20 seconds per upload.
- **Anonymous uploads** are in nobody's scope.
- **A rule that doesn't compile** turns its hunt off, with the compiler's message in `lastError`.
- **Matches** are recorded once per hunt and file.
- **API keys** need the `write` scope to change hunts and `read` to list them. Team keys can't use hunts.

## Findings

A finding is a security issue recon found, kept with its evidence and history until a retest shows it's gone. The kinds are `subdomain_takeover`, `exposed_key`, `email_spoofing` (SPF and DMARC gaps), `exposed_file` (a downloadable `.git` or `.env`, checked only on domains verified in Assets), `tls_certificate` (the certificate the site serves); see [design/coverage.md](design/coverage.md); and `vulnerable_component` (a software version the site shows with published CVEs, from OSV.dev and NVD with CISA KEV and EPSS; always a possible match with confidence `version-match` or `banner-match`, never confirmed; see [design/cve-enrichment.md](design/cve-enrichment.md)). A scan whose CVE lookups failed lists `cve` in `incomplete`. A finding belongs to you, or to a team (`teamId`). See [the design](design/findings.md).

| Request | What |
|---|---|
| `POST /findings/scan` `{"url": "...", "teamId": null}` | Run recon and record what it finds. Returns `detected`, `new`, `seenAgain`, `reopened`, and `incomplete`: the checks that didn't finish, so an empty result isn't read as clean |
| `GET /findings?status=&teamId=` | Your findings or a team's, most severe first, with `counts` by status |
| `GET /findings/{id}` | One finding with its `evidence`, `history` and `yourRole` |
| `PATCH /findings/{id}` `{"status": "...", "note": "..."}` | Change its state. `false_positive` and `accepted_risk` need a `note`. Only team owners and admins can accept a risk |
| `POST /findings/{id}/retest` | Check it again. At most once a minute per finding (`429`) |
| `GET /findings/scans?teamId=&domain=` | Past scans, newest first: `status` (`complete` or `incomplete`), `incomplete`, `scannerVersion`, counts, `startedAt`, `durationMs`. The last 100 per domain are kept |
| `GET /findings/scans/{id}` | One scan, its `findings`, and `changes` since the scan before it (`null` for the first) |

States: `new`, `confirmed`, `fixed`, `resolved`, `false_positive`, `accepted_risk`, `reopened`.
- **Nobody can set `resolved`.** Only a retest that no longer sees the issue can. Mark it `fixed`, then retest.
- **A retest that can't run** (DNS or the page failed) is `inconclusive` and changes nothing.
- A retest that still sees a `fixed` or `resolved` issue reopens it, and so does a new scan that finds it again.
- Team viewers can read findings but not change or retest them.
- Each finding has `verified`: true when its owner has verified the domain in [Assets](#assets).
- Each finding has `firstScanId` and `lastScanId`. `POST /findings/scan` also returns `scanId`, `status` and `changes`.
- `changes` lists `newSubdomains`, `goneSubdomains`, `newFindings` and `notSeenFindings` (fingerprints), and `notCompared`. A change is only listed when both scans could see it: a check that didn't finish, or a cut-short subdomain list, is never reported as "gone". "Not seen" isn't "fixed" and changes no finding. See [the design](design/scan-history.md).
- `POST /findings/scan`'s `changes` also has `newThirdParties`: providers and outside hosts this domain never used before (see [Asset map](#asset-map)).

## Assets

An asset is a domain you, or a team, have proved you control. Verdyx keeps the registrable domain (`www.shop.example.co.uk` becomes `example.co.uk`), so one proof covers its subdomains. See [the design](design/assets.md).

| Request | What |
|---|---|
| `GET /assets?teamId=` | Your assets or a team's, with `yourRole` and, for each, the `dns` record and `http` file to publish |
| `POST /assets` `{"domain": "...", "teamId": null}` | Add a domain (`201`), or return it if it's already there (`200`). At most 100 per person or team |
| `POST /assets/{id}/verify` | Check both proofs now. Returns the `asset`, the `result` (`found`, `missing` or `inconclusive`) and each check. At most once every 30 seconds per asset (`429`) |
| `PUT /assets/{id}/monitor` | Scheduled scans on or off: `{ "enabled": true, "intervalHours": 24 }` (`24` or `168`). Only verified domains can be turned on (`409`), at most 20 per owner (`409`). Returns the asset |
| `DELETE /assets/{id}` | Remove it. For a team, owners and admins only |

To verify, publish **either**:
- a DNS TXT record at `_verdyx-challenge.<domain>` with the value `verdyx-site-verification=<token>`, or
- a file at `https://<domain>/.well-known/verdyx-verification.txt` containing the token. Redirects are followed only within the domain, over HTTPS.

States: `pending`, `verified`, `lapsed`.
- **A check that can't run** (DNS or the site didn't answer) is `inconclusive` and changes nothing.
- Verified assets are checked again daily, with the method that verified them. If the proof is gone, or can't be confirmed for 30 days, the asset becomes `lapsed`. Verify it again to restore it.
- Team viewers can read assets but not add, verify, monitor or remove them.

### Asset map

Every findings scan (by hand, from CI or by monitoring) also records what the domain is made of: entities (`domain`, `host`, `ip`, `provider`, `external_host`, `ca`, `software`), and relationships between them (`has_subdomain`, `resolves_to`, `aliases`, `hosted_on`, `loads_script_from`, `sends_mail_via`, `certificate_from`, `runs`), each with its `confidence`, the `check` that saw it, `evidence`, `firstSeen`, `lastSeen` and `endedAt`. Any domain you've scanned has a map; it doesn't need to be verified. See [the design](design/asset-relationships.md).

| Request | What |
|---|---|
| `GET /assets/map?domain=&teamId=` | One root domain's `entities` (hosts carry `openFindings`) and `relationships`: current ones and those ended in the last 30 days. Also `lastScanAt` and `truncated` (over 5,000) |
| `GET /assets/dependents?entity=&teamId=` | What currently depends on an entity, across all your domains: `entity`, `domains` (how many) and `dependents` (each with `rootDomain`, `type`, `check`, `lastSeen` and its `source` entity) |

- **Nothing ends because a check failed.** A relationship ends only when a complete run of the check that saw it no longer does. A cut-short subdomain list, or a name not resolved this time, ends nothing.
- Providers are recognized from CNAME targets (`*.cloudfront.net` is AWS CloudFront) and SPF includes (`_spf.google.com` is Google Workspace). Anything else is an `external_host`.
- With an API key, both need the `read` scope.

### Monitoring

Each asset has a `monitoring` object: `enabled`, `state` (`off`, `active`,
or `paused` while the domain isn't verified), `intervalHours`, `nextScanAt`,
`lastScanAt`, `lastScanId` and `lastError`.

A monitored domain is scanned like `POST /findings/scan` on
`https://<domain>/`, in the name of the person who turned monitoring on. The
first run is the baseline. After that, a run with new live subdomains, new
issues or reopened issues sends a `monitor.changed` webhook event to that
person's webhooks, and saves it in the owner's alerts inbox (below). The
event has `alertId`, `assetId`, `domain`, `teamId`, `scanId`, `status`,
`newSubdomains`, `newFindings`, `reopened`, `findings` (each issue's `id`,
`fingerprint`, `title`, `severity` and `reason`), `topSeverity`,
`notCompared`, `newThirdParties` (each with `kind`, `name`, `label`, `type`
and `via`, the host or domain that uses it) and `url`. Only what passes the owner's alert rules is
included, and nothing is sent when nothing passes. Nothing is sent for
subdomains no longer live or issues not seen. A failed run is retried an hour
later, up to three times. See [design/monitoring.md](design/monitoring.md).

## Alerts

What monitoring found, kept per owner (a person or a team; a team shares one
inbox). The newest 500 are kept. See [design/alerts.md](design/alerts.md).

| Endpoint | |
|---|---|
| `GET /alerts?teamId=&unread=true` | Alerts, newest first (up to 200), with `unread` (the count) and `yourRole` |
| `POST /alerts/{id}/read` | Mark one read, for everyone on the team |
| `POST /alerts/read-all` | `{ "teamId" }`: mark all read. Returns `marked` |
| `GET /alerts/rules?teamId=` | The rules (defaults if never saved), and `canEdit` |
| `PUT /alerts/rules` | `{ "teamId", "newSubdomains", "newIssues", "reopened", "minSeverity", "newThirdParties" }`. `newThirdParties` defaults to `true` when left out. For a team, owners and admins only |

`minSeverity` (`info`, `low`, `medium`, `high`, `critical`) applies to issues.
New subdomains and new third parties have no severity, so it doesn't filter
them. Each alert has `newThirdParties`.

### Alert email

Each person's own setting, covering their alerts and every team they're in.
See [design/alert-email.md](design/alert-email.md).

| Endpoint | |
|---|---|
| `GET /alerts/email` | `settings` (`mode`, `digestHour`, `quietStart`, `quietEnd`, `timezone`), `address`, `addressVerified`, `emailAvailable` (SMTP is set up), `lastSentAt`, `lastError` |
| `PUT /alerts/email` | `{ "mode": "off" \| "instant" \| "daily", "digestHour": 8, "quietStart": 22, "quietEnd": 7, "timezone": "Europe/Berlin" }`. Quiet hours are both set or both `null`; they only hold back instant emails. `timezone` is an IANA name |

The default is a daily digest at 08:00 UTC of the alerts still unread. Email
only goes to a verified address, and several alerts due at once go out as one
email.

### GitHub issues

Findings become issues in one GitHub repository per owner, closed when a
retest confirms the fix and reopened if the problem comes back. See
[design/github-issues.md](design/github-issues.md) and
[integrations/github.md](integrations/github.md).

| Endpoint | |
|---|---|
| `GET /integrations/github?teamId=` | `connection` (`repo`, `repoUrl`, `minSeverity`, `enabled`, `lastSyncAt`, `lastError`, `openIssues`) or `null`, and `canEdit` |
| `PUT /integrations/github` | `{ "teamId", "repo": "owner/name", "token", "minSeverity", "enabled" }`. `token` only when connecting or replacing it; the rest keep their values when left out. The token is checked against the repository first. For a team, owners and admins only |
| `DELETE /integrations/github?teamId=` | Disconnect. Issues already opened stay as they are |

The token is never returned. `minSeverity` defaults to `high`.

## Reports

One domain's security report for you or a team: a summary, the scans in the
period, and every issue with its evidence, history and how to fix it. Any team
member can read a team's reports. See [design/reports.md](design/reports.md).

| Endpoint | |
|---|---|
| `GET /reports/domains?teamId=` | Domains with scans or findings (up to 200), newest scan first: `domain`, `lastScanAt`, `unresolved`, `verified` |
| `GET /reports/domains/{domain}?teamId=&days=90&format=json` | The report. `days` is 1 to 365. `format` is `json` (add `download=1` for a file), `md`, `csv` (one row per issue) or `html` (a printable page). 404 when the domain has never been scanned |

`summary.headline` never calls a domain clean when the last scan didn't
finish a check: `summary.lastScanGaps` lists those checks. Unresolved counts
include `fixed`, since only a retest confirms a fix. Downloads (anything but
plain `json`) are recorded in the activity log as `report.downloaded`.

## Marketplace network

`GET /api/v1/chain` (public) tells the website which network and contracts the
marketplace uses. People sign every marketplace transaction in their own
wallet; the server never holds their tokens.

```json
{
  "enabled": true,
  "chainId": 84532,
  "chainName": "Base Sepolia",
  "nativeCurrency": "ETH",
  "rpcUrl": "https://sepolia.base.org",
  "explorerUrl": "https://sepolia.basescan.org",
  "contracts": {
    "threatToken": "0x…", "bountyManager": "0x…", "reputationSystem": "0x…",
    "threatFaucet": "0x…"
  }
}
```

`enabled` is false (and `contracts` null) until the contract addresses are
configured. `rpcUrl` is `PUBLIC_CHAIN_RPC_URL` or the network's public
endpoint, never the server's own `BLOCKCHAIN_RPC_URL`.
`threatFaucet` (`THREAT_FAUCET_ADDRESS`) hands out test THREAT; it is null
when unset and always null on a mainnet.

### Bounties on a file or URL

`GET /api/v1/chain/bounties?artifact=<SHA-256 or URL>` (public) lists the
bounties posted on one file or URL, newest first, at most 20. Matching ignores
case and surrounding spaces.

```json
{
  "indexed": true,
  "bounties": [
    {
      "id": 1, "creator": "0x…", "artifactHash": "d5fb…", "artifactType": "file",
      "description": "…", "reward": "40000000000000000000", "totalStaked": "0",
      "deadline": 1795028842, "status": 0, "consensusVerdict": 0,
      "analysisCount": 0, "createdAt": 1795021643
    }
  ]
}
```

- `reward` and `totalStaked` are in THREAT's smallest unit (18 decimals), as strings.
- `deadline` and `createdAt` are Unix seconds.
- `status`: 0 open, 1 in review, 2 completed, 3 cancelled, 4 disputed.
- `consensusVerdict`: 0 none, 1 benign, 2 malicious, 3 suspicious.

This reads the gateway's copy of the chain, which an indexer refreshes every
30 seconds (`CHAIN_INDEX_INTERVAL_SECS`), so a new bounty can take that long to
appear. `indexed` is false when the marketplace isn't configured. The contract
is the source of truth: the bounty page reads it directly.

## Threat feed (STIX 2.1 / TAXII 2.1)

Scans that end malicious or suspicious are published as STIX 2.1 `indicator`s:
- one for the file's SHA-256 or the URL;
- one for each URL, domain, IP address or hash an engine extracted (up to 100 per scan).

Malicious scans are `malicious-activity` (confidence 85); suspicious ones are `anomalous-activity` (50). Extracted indicators get 60.

Every indicator links to its Verdyx report (`external_references`) and is created by the Verdyx `identity`. Ids are UUID v5s of what they describe, so they stay the same between polls.

**One scan:** `GET /api/v1/submissions/{id}/stix` returns a STIX bundle (`application/stix+json;version=2.1`) to anyone who can read the scan.

**TAXII 2.1** (read-only) at the server root, `https://api.verdyx.dev/taxii2/`:

| Request | What |
|---|---|
| `GET /taxii2/` | Discovery (public) |
| `GET /taxii2/api/` | API root (public) |
| `GET /taxii2/api/collections/` | "My scans", plus one collection per team you're in (its id is the team id) |
| `GET /taxii2/api/collections/{id}/objects/` | Objects, oldest first. Takes `added_after`, `limit` (default 100, at most 500 objects), `next` and `match[type]` (`indicator`, `identity`). Sets `X-TAXII-Date-Added-First` and `-Last` |
| `GET /taxii2/api/collections/{id}/manifest/` | The same objects' ids, versions and dates |

Collections need an API key with the `read` scope: HTTP Basic (any username, the key as the password, as OpenCTI, MISP and `taxii2-client` send it), `X-API-Key`, or Bearer. A team key sees only its team's collection. Responses use `application/taxii+json;version=2.1`.

The API root URL in discovery is absolute: `PUBLIC_API_URL` if set, otherwise the request's host.

## Protected User/Wallet/Submission/Webhook Routes

- User profile: `GET /users/me`, `PUT /users/me`, `GET /users/me/stats`
- Wallet: `POST /auth/wallet/connect` links a wallet by a signed message; balances and transfers are read and signed in the wallet itself
- Submissions: `GET /submissions`, `POST /submissions`, `POST /submissions/:id/vote`
- Webhooks: CRUD and delivery routes under `/webhooks`. Events, signatures and retries: [webhooks.md](api/webhooks.md)
- Teams: `/orgs` and `/invitations` (see [Teams](#teams))
- Audit log: `GET /users/me/audit`, `GET /orgs/{id}/audit` (see [Audit log](#audit-log))
- Your data: retention, deleting scans, export (see [Your data](#your-data))
- Retrohunt: `/retrohunts` (see [Retrohunt](#retrohunt))
- Threat feed: `/taxii2/`, `GET /submissions/{id}/stix` (see [Threat feed](#threat-feed-stix-21--taxii-21))

## Minimal Example: Login

```bash
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "analyst@example.com",
    "password": "StrongPassword123!"
  }'
```

### Two-factor sign-in

When the account has two-factor on, a right password without a code gets
`401 {"error": "two_factor_required", "code": "two_factor_required"}`. Send
the same request again with `"twoFactorCode": "123456"` (from the
authenticator app) or `"recoveryCode": "abcde-fghjk"` (each works once). A
wrong code is `401 {"error": "Invalid two-factor code"}` and counts toward the
sign-in lockout.

Settings, for a signed-in session only (API keys get 403):

| Method and path | Body | Answer |
|---|---|---|
| `GET /users/me/two-factor` | | `enabled`, `recoveryCodesLeft` |
| `POST /users/me/two-factor/setup` | `password` | `secret`, `otpauthUrl`, `qrSvg` (nothing is on until `enable`) |
| `POST /users/me/two-factor/enable` | `code` | `recoveryCodes` (shown once) |
| `POST /users/me/two-factor/disable` | `code` or `recoveryCode` | |
| `POST /users/me/two-factor/recovery-codes` | `code` or `recoveryCode` | new `recoveryCodes`; the old ones stop working |

`enable`, `disable` and `recovery-codes` start a fresh session (new cookies
for the website, new tokens in the answer otherwise). Five wrong codes or
passwords in 15 minutes give `429` for the rest of that window.

A Verdyx administrator can turn it off for someone who lost their phone and
their recovery codes: `POST /admin/users/two-factor-reset {"identifier":
"<username or email>"}`. The person is signed out and emailed.

## Posting a bounty

Bounties are posted from the website's marketplace page, signed in your own
wallet: it approves THREAT for the BountyManager and calls `createBounty`. The
server sends no transactions. A script can do the same against the contract
directly with the addresses from `GET /api/v1/chain`.

## Related Files

- OpenAPI spec: `docs/api/openapi.yaml`
- Postman collection: `docs/api/postman/Verdyx.postman_collection.json`
- JSON examples: `docs/api/examples/`
