# Two-factor sign-in for password accounts — design

## Why

A stolen or reused password is the commonest way into an account. People who
sign in with a password should be able to add a code from an authenticator
app, so the password alone isn't enough. Security reviews ask for it, and the
Trust page lists it under "Not in place yet". Google, GitHub and team SSO
sign-ins already rely on the provider's own two-factor.

## Goals

- Anyone with a password can turn on two-factor sign-in with an authenticator
  app (TOTP: 6 digits, 30 seconds, SHA-1, the format every app reads).
- Ten one-time recovery codes, shown once, for a lost phone.
- Sign-in asks for the code after the right password; a recovery code works
  instead.
- Turning it off and getting new recovery codes need a current code.
- The site admin can reset a locked-out person's two-factor from the admin
  console.
- Every change is in the audit log (so it also streams to Splunk and
  Sentinel), and the person gets an email when it's turned on, turned off or
  reset.

## Non-goals

- Teams requiring two-factor for their members (next, separately).
- Passkeys / WebAuthn, SMS or email codes.
- "Remember this device".

## Anti-goals (a failure even if it works)

- Someone with only a signed-in session (a stolen cookie) or an API key can
  turn two-factor off, swap the secret or read recovery codes.
- Setting up again replaces the secret of an account that already has
  two-factor on.
- A code works twice.
- The secret or recovery codes are readable in the database.
- Unlimited guesses at the code.
- A person locks themselves out by turning it on without a password they
  know.

## What exists (user-service)

`users.two_factor_enabled` and `two_factor_secret` columns; `enable_2fa`,
`verify_2fa`, `disable_2fa` and routes under `/api/v1/settings/2fa/*`; the
login check of `two_factor_code`; `AuthService::verify_2fa_code` (±1 step);
Google/GitHub sign-in refused for two-factor accounts. The gateway passes
none of the routes through, drops the code at login, and the site has no
page. Gaps: no recovery codes; setup overwrites an active secret; the secret
is stored in clear; codes can be replayed; comparison isn't constant-time.

## Approaches

- **A. Finish it in the user service (chosen).** Identity, passwords and the
  login check already live there; the gateway forwards, audits and emails,
  as it does for sign-in and account deletion.
- B. Move two-factor into the gateway. Duplicates identity logic in a second
  service and splits the login decision in two.
- C. Use an outside service (Auth0, Cognito). A migration of every account,
  for one feature.

## Design

### User service

- **Migration:** `users.two_factor_last_step BIGINT` (the time step of the
  last accepted code) and a `two_factor_recovery_codes` table
  (`user_id`, `code_hash`, `used_at`), cascade on user delete.
- **Secret at rest:** AES-256-GCM, key derived with HKDF from the user
  service's JWT signing key with the label `two-factor`, the same scheme the
  gateway uses for destination credentials (`siem::CredentialKey`). Stored
  as `v1:<base64>`. *(Builder's call recorded: rotating the JWT key needs
  the old key to re-seal; same limitation the gateway already has.)*
- **Code check:** current step ±1, constant-time compare, and the step must
  be greater than `two_factor_last_step`, which is updated on success.
- **Recovery codes:** 10 codes of 10 characters from an unambiguous
  alphabet, shown as `xxxxx-xxxxx`; stored as SHA-256 hashes; each works
  once; dashes and case ignored.
- **Endpoints** (all need a session, not an API key; the gateway refuses API
  keys):
  - `POST /settings/2fa/setup {password}` → `{secret, otpauthUrl}`. Refused
    if two-factor is on. Stores the pending secret, sealed.
  - `POST /settings/2fa/enable {code}` → `{recoveryCodes}`. Turns it on.
  - `POST /settings/2fa/disable {code}` (code or recovery code) → turns it
    off and deletes secret and recovery codes.
  - `POST /settings/2fa/recovery-codes {code}` → new set, old ones dropped.
  - `GET /settings/2fa` → `{enabled, recoveryCodesLeft}`.
  - Admin: `POST /admin/users/{id}/2fa/reset` (`is_admin`).
- **Login:** password right, two-factor on, no code → 401 with the message
  `two_factor_required`. Wrong code → 401 `Invalid two-factor code`, counted
  by the existing login-failure lockout. `recovery_code` is accepted in place
  of `two_factor_code`.

### Gateway

- `POST /auth/login` passes `twoFactorCode` and `recoveryCode` through, and
  answers `401 {"error":"two_factor_required","code":"two_factor_required"}`
  so the site can ask for the code. `auth.login` records
  `details.method = "password"` and `details.twoFactor = "code" | "recovery"`.
- Forwards the settings routes (session only) and the admin reset (site
  admins only).
- Audit: `account.two_factor_enabled`, `account.two_factor_disabled`,
  `account.recovery_codes_regenerated`, `account.two_factor_reset`
  (subject = the person), and `auth.login` with a recovery code.
- Email the person (the existing Mailer) when it's turned on, off or reset.

### Site

- Profile → Account → **Two-factor sign-in** card: off → "Set up" (password
  → QR code and key → enter code → recovery codes with Copy and Download,
  and "I've saved them"); on → codes left, "New recovery codes", "Turn off".
- Sign-in: on `two_factor_required`, a second step "Enter the code from your
  authenticator app", with "Use a recovery code instead"; the password isn't
  asked again.
- Admin console user row: "Reset two-factor", with a confirm.
- Trust page and privacy wording: remove "No two-factor sign-in" from "Not in
  place yet"; add it to the security list.

## Calls made after the builder check (each is a proposal the owner can overturn)

1. **Sessions.** The user service keeps one refresh token per person
   (`session:{user_id}`). Turning two-factor on or off, or getting new
   recovery codes, issues a fresh session for the browser that did it, which
   replaces the stored refresh token, so anyone else holding the old one is
   signed out when their access token expires. An admin reset deletes the
   stored session. Access tokens already issued live until they expire, as
   today.
2. **Guess limits on the settings endpoints.** A separate counter per person
   (not per sign-in name), 5 wrong codes or passwords in 15 minutes, then
   429 for the rest of the window. It doesn't touch the sign-in lockout, so
   a stolen cookie can't lock the owner out of signing in.
3. **Existing rows.** Two-factor was never reachable, so none are expected.
   A migration clears `two_factor_secret` where two-factor is off. A secret
   without the `v1:` prefix on an account with it on is still accepted, and
   re-sealed at the next successful code. Such accounts can make recovery
   codes from the card.
4. **New recovery codes** accept a current code or a recovery code (the
   lost-phone path). The recovery code used is spent.
5. **Emails come from the user service** (`services/mailer.rs`), which owns
   the address. The admin-reset email says a Verdyx administrator reset it,
   without naming them. **Audit:** the gateway records it with the admin as
   actor and the person as subject. Admins can reset any other account,
   admins included, but not their own (they use the card).
6. **Sign-in audit.** The step that returns `two_factor_required` writes no
   `auth.login_failed`. A wrong code writes `auth.login_failed` with
   `details.reason = "invalid_two_factor"`. `forward_auth` passes this one
   401 body through instead of a bare Unauthorized.
7. **Accounts without a usable password** (made through Google, GitHub or
   SSO) can't start setup, because setup asks for the current password. The
   card says to set a password first ("Forgot password" works for them).
   Google and GitHub sign-in stay refused while two-factor is on, as the
   user service already does, and the card says so before setup.

## Left to the builder

QR rendering (a small library or an SVG from the URL), exact copy, where the
card sits on the Account tab, and status codes not named above.
