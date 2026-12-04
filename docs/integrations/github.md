# GitHub issues

Verdyx can put findings in a GitHub repository as issues:

- An issue opens for each unresolved finding at or above the severity you
  choose (high and critical by default).
- When a Verdyx retest confirms the fix, Verdyx comments with the result and
  closes the issue as completed.
- When someone closes the finding in Verdyx as a false positive or an
  accepted risk, Verdyx comments with who and why, and closes it as not
  planned.
- If the problem comes back, Verdyx reopens the issue.

Verdyx syncs about once a minute, and opens at most 10 issues a minute per
connection, so connecting to a busy account doesn't flood the repository.

## 1. In GitHub: create a fine-grained token

1. Open **Settings → Developer settings → Personal access tokens →
   Fine-grained tokens → Generate new token**
   (<https://github.com/settings/personal-access-tokens/new>).
2. **Resource owner:** the user or organization that owns the repository.
   An organization may need to approve fine-grained tokens first.
3. **Repository access:** *Only select repositories*, and pick the one
   repository.
4. **Permissions → Repository permissions → Issues:** *Read and write*.
   Nothing else is needed.
5. Choose an expiry, generate it, and copy it.

Use a repository where your team already tracks work, or a private one just
for security issues. Issues in a public repository are public, so findings
there would be too.

## 2. In Verdyx: connect it

**Dashboard → Alerts → GitHub issues.** Pick yourself or the team at the
top (for a team, owners and admins can do this), then enter the repository
as `owner/name`, paste the token, choose the severity, and **Connect**.
Verdyx checks the token against the repository before saving it.

The token is stored encrypted and never shown again. To use a new one, paste
it into **Replace access token** and save.

## When something goes wrong

The card shows the last error.

- **"GitHub refused the token"**: it expired or was revoked. Create a new
  one and save it. Verdyx turns the connection off until you do, so it
  doesn't keep retrying.
- **"The token can't reach this repository's issues"**: the token doesn't
  cover that repository, or lacks *Issues: Read and write*.
- **Rate limits** and GitHub outages are retried on the next sync.

## What it doesn't do (yet)

- Closing or reopening an issue in GitHub doesn't change the finding. Retest
  the finding in Verdyx; Verdyx then closes the issue.
- No labels or assignees are set; add them in GitHub as usual.
- GitHub Enterprise Server isn't supported yet.
