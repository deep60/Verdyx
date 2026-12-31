# Tines

A ready-made Tines story that checks hashes and links, scans files and links, and hands you the verdict.

> The story is written to match Tines' export format, but it hasn't been imported into a live tenant yet. Try it with the test values first, and [tell us](https://github.com/deep60/Verdyx/issues) if anything is off.

## 1. Create an API key

In Verdyx, open your team's page and create an API key with the **read** and **scan** scopes. A team key saves scans to the team and can't change the account.

## 2. Set it up in Tines

1. Create a **text** credential named exactly `verdyx_api_key` and paste the key in. If Tines asks which domains may use it, enter `api.verdyx.dev`.
2. Download [verdyx-tines-story.json](https://github.com/deep60/Verdyx/raw/main/integrations/packages/verdyx-tines-story.json) and drag it onto your Tines dashboard to import it.
3. Open the story and run **Hash to check**. **Hash result** should show `found: false` and an empty `error`. That proves the key works, and uses no scan quota. Then run **Link to check** once to see a full scan.

## 3. The three lanes

| Start here | What happens | Result |
|---|---|---|
| **Hash to check** | Looks up a SHA-256 | **Hash result** |
| **Link to check** | Looks up a link, and scans it if there's no verdict yet | **Link result** |
| **File to scan** | Uploads a file, sent as base64, and waits | **File result** |

Connect your own webhook, email or alert to a lane's first step, and point its value at your event. For example, set the link to `<<my_webhook.body.url>>`. The story has no webhook of its own: a shared story would give everyone the same webhook secret.

Connect your next steps to the result. Its `verdict` is `malicious`, `suspicious`, `clean` or `unknown`. **Unknown means there's no verdict, not that it's safe.**

- Lookups find only scans your key may open.
- The story checks a running scan every 15 seconds and stops after 20 minutes with `unknown`. `report_url` still opens the report.
- With a personal key, add `organizationId` to the payload of **Scan link** and **Scan file** to save scans to a team.
- If a request is refused, for example because the key is wrong or the scan quota is used up, the verdict is `unknown` and `error` in the result says why. Check `error` before treating a file or link as merely unknown.
- To scan an email, give the file a name ending in `.eml`.

A scan verdict is one input. Have a person approve steps such as blocking or isolating until you've seen how it does on your own files.
