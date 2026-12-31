# Phishing mailbox worker

A Cloudflare Email Worker that receives mail for `report@verdyx.dev`
(and `report+<team>@verdyx.dev`) and hands it to the API. The API decides
what to take. What it does for teams is in
[docs/integrations/phishing-mailbox.md](../../docs/integrations/phishing-mailbox.md).

## Setting it up

Deploy the API first: until it knows the key, senders are asked to try again.

1. Make a key and keep it in your clipboard:

   ```bash
   openssl rand -hex 32 | tr -d '\n' | pbcopy
   ```

2. On the server, add it to the gateway's environment as `REPORT_MAILBOX_KEY`
   and restart both gateways. Replies need the gateway to have the `SMTP_*`
   and `EMAIL_FROM` settings too.

3. From this folder, deploy the worker, then paste the same key when asked:

   ```bash
   npx wrangler deploy
   ```

   ```bash
   npx wrangler secret put REPORT_MAILBOX_KEY
   ```

4. In the Cloudflare dashboard, open **Email Service → Email Routing** for
   `verdyx.dev`:
   - under **Settings**, turn on **Subaddressing**, so `report+acme@` reaches
     the `report@` rule;
   - under **Routing rules**, add the address `report@verdyx.dev` with the
     action **Send to a Worker** and choose `verdyx-phishing-mailbox`.

5. Turn the mailbox on for your own team and forward an email to its address.
   It should be under **Recent reports** within a minute.

Cloudflare supports catch-all rules on the main domain only, which is why the
address uses `+` and not a subdomain of its own.

To use another address, set `REPORT_MAILBOX_ADDRESS` on the gateway and change
the routing rule.

## If mail doesn't arrive

| The API's answer | What happens to the mail | Meaning |
|---|---|---|
| `200` | taken | |
| `422` | bounces, with the reason | unknown address, sender not accepted, or no scans left this month |
| `401` | tried again later | the two keys differ |
| `429` | tried again later | too many reports this hour |
| `503` | tried again later | `REPORT_MAILBOX_KEY` isn't set on the gateway, or is under 32 characters |

`npx wrangler tail verdyx-phishing-mailbox` shows failures as they happen.

## Tests

```bash
node --test
```
