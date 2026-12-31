# Team two-factor sign-in

**Why:** companies ask whether a team can require two-factor. It could only do
so through its own identity provider.

**Rule:** an owner or admin turns on **Require two-factor sign-in**. Members
who don't meet it stay in the team, but it's locked for them right away.

**What meets it:** two-factor on the account, or a session (or personal API
key made in one) that came through this team's own SSO. Google and GitHub
don't: they don't say whether a second factor was used.

**Approaches**

1. *Refuse sign-in* without two-factor. Rejected: it takes away the person's
   own account, and they need to sign in to set two-factor up.
2. *Lock the team* (chosen). The account keeps working; the team opens as soon
   as two-factor is on.
3. *A grace period.* Rejected for now: the team stays exposed meanwhile.

**How**

- `services/team_lock.rs` works out the locked teams once per request; if it
  can't, the request is refused. `member_role` answers "not a member" for a
  locked team. Queries that don't ask for a role leave locked teams out,
  including scans the person saved to the team: otherwise a stolen password
  would still reach them.
- user-service owns two-factor. The gateway keeps a copy, set to off *before*
  user-service turns it off, so a failure on the way locks rather than opens.
- Background work has no session. Alerts set up before the rule keep arriving.
  A personal webhook added or changed later gets nothing about the team while
  its owner has no two-factor, and personal hunts skip the team's scans.

**Not affected:** team API keys, Verdyx administrators.
