# Two-factor sign-in

People who sign in with a password can also require a code from an
authenticator app (Google Authenticator, 1Password, Authy and others).

## Turning it on

Profile → Account → **Two-factor sign-in** → **Set up**.

1. Enter your password.
2. Scan the QR code with your app, or type in the key shown under it.
3. Enter the 6-digit code the app shows. Two-factor is now on.
4. Save the 10 recovery codes. They are shown once. Each one signs you in
   once if you lose your phone.

You get an email whenever two-factor is turned on or off.

Google and GitHub sign-in stop working while two-factor is on: sign in with
your password and a code. If you only ever used Google or GitHub, set a
password first with **Forgot password?** on the sign-in page. Team single
sign-on keeps working; your team's identity provider handles its own second
factor. If your team requires SSO, the sign-in page sends you there before
asking for a code.

## Signing in

After your password, the sign-in page asks for the code. Choose **Use a
recovery code instead** if you don't have your phone. A wrong code counts
toward the same 15-minute lockout as a wrong password, and an account gets at
most 10 wrong codes in 15 minutes however its name is typed.

## Requiring it for a team

An owner or admin turns on **Require two-factor sign-in** under Teams →
Sign-in. They have to meet the rule themselves first. It takes effect
right away, and members without it get an email.

A member without two-factor stays in the team, and can still sign in and use
their own account, but the team is locked for them until they set it up: they
can't see its scans (including ones they saved to it), settings, issues or
alerts, on the site, through the API or with a personal API key. They can
leave the team.

What gets a member in:

- two-factor on their account, or
- signing in through the team's own single sign-on, whose identity provider
  handles the second factor. That lasts for the session, and for personal API
  keys made in it. Someone already signed in that way when this feature was
  released signs in once more.

Google and GitHub sign-in don't count, because they don't tell Verdyx whether
a second factor was used.

Team API keys keep working, and so do alerts already set up to go to a locked
member. A personal webhook that member adds or changes afterwards gets nothing
about the team until they turn two-factor on, even if they sign in through
SSO: SSO members can use a team webhook. Verdyx administrators aren't
affected.

If a member turns two-factor off, or an administrator resets it, the
team locks again. The Members list shows owners and admins who has it on.

## Recovery codes

**New recovery codes** on the card makes 10 new ones; the old ones stop
working. The card shows how many are left.

## Lost your phone and your recovery codes

Write to privacy@verdyx.dev from the address on the account. After checking
it's you, a Verdyx administrator turns two-factor off; you're signed out and
emailed, and can turn it on again.

## How it works

- Codes follow RFC 6238 (TOTP): 6 digits, 30-second steps, SHA-1. The step
  before and after are accepted for clock drift, and a code is never
  accepted twice.
- The app's key is stored encrypted (AES-256-GCM), with a key derived from
  the JWT signing key. Setting `TWO_FACTOR_ENCRYPTION_KEY` gives two-factor
  its own key, so the JWT key can later change without breaking it. Setups
  made before it was set still work, and move to it on their next sign-in.
  Once set, keep it: changing or removing it breaks the setups using it.
- Recovery codes are stored as SHA-256 hashes.
- Turning it off or making new recovery codes needs a code or a recovery
  code, not just a signed-in session. Five wrong codes or passwords on these
  settings in 15 minutes block them for the rest of that window.
- API keys can't read or change two-factor settings.
- The activity log records `account.two_factor_enabled`,
  `account.two_factor_disabled`, `account.recovery_codes_regenerated`,
  `account.two_factor_reset`, and `details.twoFactor` on `auth.login`. See
  [API.md](API.md#two-factor-sign-in).
