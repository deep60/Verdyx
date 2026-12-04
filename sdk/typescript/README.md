# verdyx (JavaScript/TypeScript)

The `verdyx` command and a JavaScript/TypeScript SDK for [Verdyx](https://verdyx.dev) malware and URL scanning. Node.js 18 or later, no dependencies.

## Install

The `verdyx` command:

```bash
npm install -g verdyx
```

The SDK, in a project:

```bash
npm install verdyx
```

Or run the command once without installing: `npx verdyx scan file.exe`.

## API key

Create a key on your profile page at verdyx.dev (**API keys** tab), with the `read` and `scan` scopes. Then set it in your environment:

```bash
export VERDYX_API_KEY=vdx_...
```

Without a key, scans are anonymous and more tightly rate limited. The CLI reads the key only from the environment, never from an argument, so it doesn't end up in shell history or process lists.

## The command

```bash
verdyx scan suspicious.exe https://example.com/login
```

```text
MALICIOUS  suspicious.exe             3/4 voting engines flagged it  https://verdyx.dev/analysis/…
CLEAN      https://example.com/login  0/3 voting engines flagged it  https://verdyx.dev/analysis/…
```

| Command | What it does |
|---|---|
| `verdyx scan <file-or-url>...` | Submit, wait, print the verdicts |
| `verdyx result <scan-id>...` | Show the result of earlier scans |
| `verdyx similar <scan-id>` | Files similar to a scanned file, by fuzzy hash (needs a key) |
| `verdyx exposure <url>...` | A findings scan of a site, for CI (needs a key) |
| `verdyx engines` | List the engines and whether each is online |

| Option | |
|---|---|
| `--json` | Print JSON instead of a table |
| `-v`, `--verbose` | Also show each engine's result |
| `--fail-on <level>` | Exit with code 2 when a verdict is at least `malicious` (default), `suspicious`, or `never` |
| `--timeout <seconds>` | Stop waiting after this long (default 300). The scan keeps running; fetch it later with `verdyx result` |
| `--no-wait` | Submit and print the scan ids |
| `--output <file>` | Also write the JSON results to a file |
| `--summary <file>` | Append a Markdown table (for `$GITHUB_STEP_SUMMARY`) |
| `--team <id>` | Save the scans to a team |

Exit codes: `0` everything is fine, `1` an error, a failed scan or a timeout, `2` a verdict reached `--fail-on`. That makes it usable as a gate in any CI system:

```bash
verdyx scan --fail-on suspicious dist/*.exe || exit 1
```

### Exposure scans of your sites

`verdyx exposure` runs a Verdyx findings scan of a site: subdomain takeovers, keys in public JavaScript, SPF and DMARC gaps, the TLS certificate, published CVEs for the software versions it shows, and exposed `.git` or `.env` files on domains verified in Assets. Findings are kept in Verdyx like any other scan, so the console, alerts and GitHub issues see them too.

```bash
verdyx exposure https://example.com https://app.example.com
```

```text
example.com  COMPLETE  2 issue(s)  https://verdyx.dev/dashboard#findings
  ✗ HIGH     new            Possible subdomain takeover of old.example.com (Heroku)
    LOW      confirmed      DMARC p=none on example.com
```

It exits with `2` only when the scan finds a **new or reopened** issue at or above `--fail-on` (default `high`), so issues you already know about don't fail every build. `--all` counts every unresolved issue instead. A check that couldn't run is shown as `INCOMPLETE` and never read as clean. It needs an API key with the `scan` and `read` scopes; `--team <id>` saves the findings to a team you're a member of. `--json`, `--output` and `--summary` work as for `scan`.

## MCP server for AI assistants

`verdyx mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io) server over stdio. Claude, Cursor, VS Code and other MCP clients can then scan files and links during a conversation, for example: "is this download safe?" or "check this link before I open it".

| Tool | What it does |
|---|---|
| `scan_url` | Scan a URL and return the verdict, each engine's result and the report link |
| `scan_file` | Upload a local file and return the same |
| `get_scan_result` | Check an earlier scan by id |
| `find_similar_files` | Files similar to an earlier file scan, by TLSH, ssdeep or imphash |
| `list_engines` | Which engines are online |

Each result comes back as readable text for the model, plus the same data as structured JSON.

**Which files it can read.** `scan_file` uploads files to Verdyx, so an assistant that has been tricked by a malicious web page or document could try to make it upload private files. To stop that:
- **Allowed folders only:** it reads files only inside the folders in `VERDYX_MCP_ROOTS`, separated by `:` (`;` on Windows).
- **Default:** without that setting, it uses the folder the server starts in. It never defaults to your home folder or the filesystem root.
- **No escaping through links:** a symlink that points outside the allowed folders is refused.
- **No hidden files:** files whose path inside the folder includes a hidden name (`.ssh`, `.aws`, `.env` and so on) are always refused.

Set it to a downloads or quarantine folder, not your whole home folder.

**Claude Code:**

```bash
claude mcp add verdyx --env VERDYX_API_KEY=vdx_... --env VERDYX_MCP_ROOTS="$HOME/Downloads" -- verdyx mcp
```

**Claude Desktop, Cursor and other clients** that use a JSON config (`claude_desktop_config.json`, `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "verdyx": {
      "command": "verdyx",
      "args": ["mcp"],
      "env": {
        "VERDYX_API_KEY": "vdx_...",
        "VERDYX_MCP_ROOTS": "/Users/you/Downloads"
      }
    }
  }
}
```

This needs `npm install -g verdyx` first. Without installing it, use `"command": "npx"` with `"args": ["-y", "verdyx", "mcp"]`.

## The SDK

```js
import { Verdyx } from "verdyx";

const client = new Verdyx(); // reads VERDYX_API_KEY

const result = await client.scan("suspicious.exe");
console.log(result.verdict);   // "malicious" | "suspicious" | "clean" | "unknown"
console.log(result.votes);     // { malicious: 3, suspicious: 0, clean: 1, total: 4 }
console.log(result.reportUrl); // https://verdyx.dev/analysis/…
for (const e of result.engines) console.log(e.name, e.verdict, e.vote, e.reason);
```

The steps separately:

```js
const sub = await client.submitUrl("https://example.com/login", { teamId: "…" });
const result = await client.waitForResult(sub.id, { timeoutSeconds: 120, onStatus: console.log });
```

Files can also be bytes: `client.submitFile(buffer, { filename: "invoice.pdf" })`.

Exposure scans of sites:

```js
import { Verdyx, blockingFindings } from "verdyx";

const scan = await new Verdyx().scanExposure("https://example.com");
console.log(scan.status, scan.incomplete); // "complete", []
const blocking = blockingFindings(scan, { failOn: "high" }); // new or reopened, high or critical
```

Errors are `VerdyxError`, with `status` (the HTTP status) and `body`. A scan that doesn't finish in time throws `ScanTimeoutError`; the scan keeps running on the server. Reads are retried on network errors, 429 and 502–504, honouring `Retry-After`. Uploads aren't retried, so a lost response can't create a second scan.

| Option | Default |
|---|---|
| `apiKey` | `VERDYX_API_KEY` |
| `apiUrl` | `VERDYX_API_URL`, then `https://api.verdyx.dev` |
| `webUrl` (for report links) | `VERDYX_WEB_URL`, then `https://verdyx.dev` |
| `maxRetries` | 3 |
| `fetch` | the global `fetch` |

## Tests

```bash
node --test test/*.test.js
```

The tests run against `test/mock-server.js`, a stand-in for the API that never touches production.
