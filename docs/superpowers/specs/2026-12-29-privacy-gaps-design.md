# Closing four privacy gaps

Approved 29 December 2026. The security questionnaire and DPA had to admit
each of these; customers will ask.

| Gap | Before | After |
|---|---|---|
| Deleting a team | Scans went back to whoever uploaded them, files kept | Scans, results and files are deleted at once, for good |
| Error reports | Could hold email addresses, IP addresses and links | Blanked in every server report before it's sent |
| Links in emails | Opened by our server; whole address sent to lookup services | Never opened; looked up without what follows `?` or `#` |
| Team export | None | Owners and admins download one JSON file |

## Decisions

- **Deletion is immediate, with no undo** (the user's choice over a 30-day
  hold). Only an owner can do it, after typing the team's name and seeing how
  many scans go. The export is offered first.
- **Scans with a bounty stay**, since others may have stakes on them, and go
  back to the uploader. Bounties are on chain and matched by hash or link, so
  this counts only an open one posted by the uploader or a team member:
  otherwise a stranger could post one to stop a customer's deletion.
- **An interrupted account deletion is finished by the daily run.** A paid
  team's subscription is cancelled before anything is deleted.
- The same happens when a team's only member deletes their account.
- Scans go in batches, then a last locked step takes any that arrived
  meanwhile together with the team, so none can be left without a team. If it
  fails part-way, the team is still there and the owner can try again.
- **Reporters' addresses are no longer written to the activity log.** It is
  append-only by a database rule, so they couldn't be removed later. The
  mailbox keeps them, and deletes them with the scan.
- **Error reports** are cleaned in one place, `before_send`, so no log line has
  to remember. The servers' own logs are unchanged.
- **Email links**: a path that contains an email address (plain, encoded or
  base64) is cut to the site. Our own checks still see the whole link; they run
  on our server. Cost: fewer catches for shortened links and for links listed
  only by their full address. Links people submit themselves are unchanged.
- **The export** is streamed in pages, so a big team can't exhaust the
  gateway's memory or hold a database connection while it downloads. No files,
  no secrets, and no members' IP addresses, which admins can't see today.
