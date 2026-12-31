# Where your files go

Verdyx is private by default. Your files stay with Verdyx, and your reports
are yours, or your team's, until you choose otherwise.

## Your files

An uploaded file is stored on Verdyx's own server (Oracle Cloud, India) and read by Verdyx's
own engines: the static, heuristic, YARA and signature engines, the
Office/PDF/Android analyzers, ClamAV and the Windows-program model. These all
run on Verdyx's servers.

**Other services get the file's hash, not the file.** A hash is a fingerprint:
it can't be turned back into the file. Scans look the hash up on:

| Service | What it's sent |
|---|---|
| VirusTotal | the hash, to read its last analysis (and, for Behavioral analysis, its sandbox report) |
| MalwareBazaar (abuse.ch) | the hash, to check its list of known malware |
| Hybrid Analysis | the hash, when Verdyx has a key for it |

**The one exception is Behavioral analysis.** If VirusTotal has no sandbox
report for the file, Behavioral analysis can upload the file so VirusTotal's
sandboxes run it. VirusTotal keeps uploaded files and its customers can
download them, so this is **off by default**:

- For scans you save to your own account, you decide: profile → **Account** →
  **Privacy** → *Let Behavioral analysis upload my files to VirusTotal*.
- For scans saved to a team, the team decides. Owners and admins set it in the
  same place.
- Scans made while signed out never upload their file.
- The choice is recorded on each scan when it's made. Changing it later
  doesn't affect earlier scans.

When the upload isn't allowed, the report says so: *"The file wasn't
uploaded: sharing files with VirusTotal is off in your privacy settings."*
Every report also says whether its file stays with Verdyx.

## Web addresses

A URL scan visits the address from Verdyx's servers, and looks it up on
VirusTotal, Google Safe Browsing, URLhaus and ThreatFox. These services see the
address, including anything in it such as a query string. Don't scan an
address that carries a password or a private token.

A website check asks more services about the site's domain or IP address. Every
outside service, and what it gets, is listed at
[verdyx.dev/subprocessors](https://verdyx.dev/subprocessors); the list is kept in
`frontend/client/src/lib/subprocessors.ts`.

## Who can open a report

| Scan | Who can open it |
|---|---|
| Saved to your account | You |
| Saved to a team | The team's members, and the team's API keys |
| Posted with a bounty | Any signed-in analyst, so they can work on it |
| Shared by link | Anyone with the link, signed in or not |
| Made while signed out | Anyone with the link, since there's no account to tie it to |

Verdyx administrators can open any scan, for support and abuse handling.

**Sharing by link** is off for every scan until its owner turns it on, with
the *Share by link* switch at the top of the report. Whoever may delete the
scan may change it: the person who made it, or a team owner or admin. It can
be turned off again at any time. Each change is written to the activity log.

A scan shared by link doesn't show up anywhere else: not in anyone's lists,
similarity search, live hunts or retrohunts. Those only cover scans you could
already open without the link.

## Emails sent to a team's phishing mailbox

When someone forwards an email to a team's
[phishing mailbox](integrations/phishing-mailbox.md), Verdyx keeps the email
as a team scan, and the sender's address with it. Only the team's members can
see them: these scans can't be shared by link. Deleting the scan deletes both,
though the team's audit log keeps its entry until it expires. When the scan
finishes, Verdyx may email the sender the verdict.

## Reports of wrong verdicts, and model training

If a verdict looks wrong, anyone signed in who can open the scan can report
it ("should be malicious" or "should be safe", with a reason). Verdyx's owner
reviews every report. A confirmed report can become a training example for
Verdyx's own detection models. Only what the model reads is kept: the
features computed from a Windows program, or a link's address, final address
and redirects. Never the file, and never the page.

This is on unless you turn it off: profile → **Privacy** → **Don't use my
files to improve the models**, or the same switch for a team (owners and
admins). Like the VirusTotal choice, it's recorded on each scan when the scan
is made (`submissions.may_train`), so changing it affects new scans only.
Scans made before this feature, and scans made while signed out, are never
used.

Deleting a scan, your account or a team deletes the reports and examples
made from it. Training uses a file the owner exports from the admin page,
rebuilt in full each time, so the next export leaves them out.

## How long it's kept

Uploaded files are deleted after a set time, and you can choose how long
scans are kept, or delete one at any time. See profile → **Account** → **Keep
my scans**.

## API

| Request | What it does |
|---|---|
| `GET /api/v1/users/me/privacy` | Your setting, and your teams' |
| `PUT /api/v1/users/me/privacy {"shareFilesWithVirusTotal": true}` | Change yours (sessions only) |
| `PUT /api/v1/orgs/{id}/privacy {"shareFilesWithVirusTotal": true}` | Change a team's (owners and admins) |
| `PUT /api/v1/users/me/privacy {"trainOnFiles": false}` | Don't use your files to improve the models (sessions only); also works on a team's |
| `POST /api/v1/submissions/{id}/report {"shouldBe": "safe", "reason": "…"}` | Report a wrong verdict (sessions only) |
| `GET /api/v1/submissions/{id}/report` | Your report on a scan, and its status |
| `PUT /api/v1/submissions/{id}/sharing {"sharedByLink": true}` | Share a report by link, or stop |

Each scan's JSON has `sharedByLink` and `mayUploadFile`.
