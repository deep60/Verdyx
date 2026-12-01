# Alert email: instant or daily, with quiet hours

Status: second slice of alerts (5b), in progress.

## Why

The alerts inbox (see [alerts.md](alerts.md)) only helps if someone opens the
console. Email brings alerts to people, without needing a webhook.

## Who gets an email

When an alert is saved:

- a **personal** alert is queued for its owner;
- a **team** alert is queued for every member of the team, viewers included,
  since anyone on the team can read the inbox.

Each person's own settings then decide when, or whether, it's sent. Email
only goes to an address the person has **verified**. Otherwise the settings
page says why nothing arrives.

## Settings (per person)

`GET` and `PUT /alerts/email`:

- **mode:**
  - `daily` (the default): one digest a day of the alerts still unread;
  - `instant`: as alerts arrive;
  - `off`.
- **digestHour:** the hour (0 to 23) the digest is sent, in the person's time
  zone. Default 8.
- **quietStart and quietEnd:** optional hours. During them, instant emails
  wait and go out together when quiet hours end. They don't apply to the
  digest, which already has its own hour.
- **timezone:** an IANA name such as `Europe/Berlin`. The console fills it in
  from the browser.

The settings apply to the person's own alerts and to every team they're in.
Turning the inbox's alerts off for one team isn't in this slice.

## Sending

A worker runs every minute. For each person with queued alerts, it decides:

- `off`: drop the queue.
- `instant`: send now, unless it's quiet hours.
- `daily`: send once it's past `digestHour` in their time zone, if no digest
  has gone out today.

Before sending, alerts that were already read are dropped, and so are team
alerts for a team the person has left. Everything left goes in **one**
email, so a burst of alerts never turns into a burst of emails. The email is
plain text. It lists each alert's domain, what changed and the most severe
issues, links to the Alerts tab, and says how to change these settings.

If sending fails, the queue is kept and retried with backoff (1, 2, 4… up to
60 minutes). The last error is shown on the settings page. Queued alerts older
than three days are dropped.

The worker reserves each person before sending, so two gateways never send
the same email.

## Configuration

Mail goes out over SMTP, with the settings that already send password resets:
`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME` (or `SMTP_USER`), `SMTP_PASSWORD` and
`EMAIL_FROM`. Without them, nothing is queued for sending, the worker idles, and
the settings page says email isn't available on this server.

Why the gateway sends mail itself instead of going through
`notification-service`: that service's send endpoint is a test endpoint for two
fixed events, it has no authentication, and it keeps its own preferences in
another database. Sending from the gateway reuses the alerts, the users and
the SMTP settings already in hand.

## Not in this slice

- HTML email.
- Per-team or per-domain email settings.
- An unsubscribe link that works without signing in.
