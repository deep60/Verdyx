import demistomock as demisto
from CommonServerPython import *  # noqa: F403
from CommonServerUserPython import *  # noqa: F403

import os
import re
from urllib.parse import quote

VENDOR = "Verdyx"
VERSION = "1.0.0"
NO_SHA256 = "Verdyx looks up files by SHA-256 only."
SCORES = {
    "malicious": Common.DBotScore.BAD,
    "suspicious": Common.DBotScore.SUSPICIOUS,
    "clean": Common.DBotScore.GOOD,
}
FINISHED = ("completed", "failed")
MAX_FILE = 100 * 1024 * 1024


class Client(BaseClient):
    def __init__(self, base_url, api_key, verify, proxy, team_id=None, reliability=None):
        api_key = api_key.strip()
        # Checked here because the HTTP library quotes a bad header in its error.
        if not re.match(r"^[A-Za-z0-9_]+\Z", api_key):
            raise DemistoException("The API key is empty or has characters a Verdyx key can't have. Paste it again.")
        super().__init__(
            base_url=base_url.rstrip("/") + "/api/v1",
            verify=verify,
            proxy=proxy,
            headers={"X-API-Key": api_key, "Accept": "application/json", "User-Agent": "verdyx-xsoar/" + VERSION},
        )
        self.team_id = team_id
        self.reliability = reliability

    def read(self, method, path, **kwargs):
        """A request that changes nothing, so it's safe to repeat."""
        return self._http_request(
            method, path, timeout=60, retries=3, backoff_factor=1, status_list_to_retry=[429, 502, 503, 504],
            error_handler=raise_api_error, **kwargs)

    def lookup(self, **what):
        return self.read("POST", "/submissions/lookup", json_data=what).get("scan")

    def submit(self, fields, files=None):
        if self.team_id:
            fields["organizationId"] = self.team_id
        # Not retried: a retry after a lost answer could scan twice.
        # Text fields go as (None, value) so a link is multipart too.
        parts = {k: (None, v) for k, v in fields.items()}
        parts.update(files or {})
        return self._http_request(
            "POST", "/submissions/file", files=parts, timeout=300, error_handler=raise_api_error)["id"]

    def scan(self, scan_id):
        return self.read("GET", "/submissions/" + quote(scan_id, safe=""))

    def consensus(self, scan_id):
        try:
            return self.read("GET", "/submissions/{}/consensus".format(quote(scan_id, safe="")))
        except DemistoException as e:
            # Completed, but no engine gave an answer.
            if e.res is not None and e.res.status_code == 404:
                return {}
            raise

    def engines(self, scan_id):
        return self.read("GET", "/submissions/{}/analyses".format(quote(scan_id, safe="")))


def raise_api_error(res):
    hints = {
        401: "the API key is missing, revoked or expired",
        403: "the API key isn't allowed to do this; it needs the read and scan scopes",
        404: "not found, or not visible to this API key",
        413: "the file is larger than the 100 MB limit",
        429: "rate limited, or the team's scan quota is used up",
    }
    try:
        detail = res.json().get("message") or res.json().get("error")
    except (ValueError, AttributeError):
        detail = None
    text = ": ".join(str(p) for p in (hints.get(res.status_code), detail) if p) or "request failed"
    raise DemistoException("Verdyx answered HTTP {}: {}".format(res.status_code, text), res=res)


# ── Results ──────────────────────────────────────────────────────────────


def verdict_of(status, value):
    """Only a completed scan has a verdict. Anything else is unknown, never clean."""
    value = str(value or "unknown").lower()
    value = "clean" if value == "benign" else value
    return value if status == "completed" and value in SCORES else "unknown"


def scan_context(scan_id, status, details, consensus, report_url):
    return remove_empty_elements({
        "ID": scan_id,
        "Type": details.get("type"),
        "Status": status,
        "Verdict": verdict_of(status, consensus.get("finalVerdict")),
        "Explanation": consensus.get("explanation"),
        "MaliciousVotes": consensus.get("maliciousVotes"),
        "SuspiciousVotes": consensus.get("suspiciousVotes"),
        "CleanVotes": consensus.get("cleanVotes"),
        "TotalVotes": consensus.get("totalVotes"),
        "SHA256": details.get("sha256"),
        "Filename": details.get("filename"),
        "URL": details.get("url"),
        "FailureReason": details.get("failureReason"),
        "ReportURL": report_url,
    })


def from_lookup(scan):
    return scan_context(scan["submissionId"], scan["status"], scan, dict(scan, finalVerdict=scan.get("verdict")),
                        scan.get("reportUrl"))


def load_scan(client, scan_id):
    """A scan's context, and its raw answers."""
    raw = client.scan(scan_id)
    status = str(raw.get("analysisStatus") or raw.get("status") or "pending").lower()
    consensus = client.consensus(scan_id) if status == "completed" else {}
    link = raw.get("url")
    details = {
        "type": raw.get("submissionType"),
        "url": link,
        # For a link the stored hash and name are of its text, not of a file.
        "sha256": None if link else raw.get("fileHash"),
        "filename": None if link else raw.get("originalFilename"),
        "failureReason": raw.get("failureReason"),
    }
    context = scan_context(scan_id, status, details, consensus, "https://verdyx.dev/analysis/" + quote(scan_id, safe=""))
    return context, {"submission": raw, "consensus": consensus}


def indicator(client, value, kind, context, message=None):
    """XSOAR's own score for a file or link. `context` is None when nothing was found."""
    verdict = (context or {}).get("Verdict", "unknown")
    score = SCORES.get(verdict, Common.DBotScore.NONE)
    if not context:
        message = message or "No results found"
    elif score == Common.DBotScore.NONE:
        message = "The scan has no verdict (status: {}).".format(context["Status"])
    bad = score == Common.DBotScore.BAD
    dbot = Common.DBotScore(
        indicator=value, indicator_type=kind, integration_name=VENDOR, score=score, reliability=client.reliability,
        malicious_description=((context or {}).get("Explanation") or "Verdyx found it malicious.") if bad else None,
        message=message)
    if kind == DBotScoreType.URL:
        return Common.URL(url=value, dbot_score=dbot)
    hash_type = get_hash_type(value)
    known = {hash_type: value} if hash_type != "Unknown" else {}
    return Common.File(dbot_score=dbot, name=(context or {}).get("Filename"), **known)


def result(context, raw, found=None):
    votes = "{} malicious, {} suspicious, {} clean".format(
        context.get("MaliciousVotes", 0), context.get("SuspiciousVotes", 0), context.get("CleanVotes", 0))
    row = {
        "Verdict": context["Verdict"], "Status": context["Status"],
        "Votes": votes if context["Status"] == "completed" else None,
        "Target": context.get("URL") or context.get("Filename"), "SHA256": context.get("SHA256"),
        "Why": context.get("Explanation") or context.get("FailureReason"),
        "Report": context.get("ReportURL"), "Scan ID": context["ID"],
    }
    return CommandResults(
        outputs_prefix="Verdyx.Scan", outputs_key_field="ID", outputs=context, raw_response=raw, indicator=found,
        readable_output=tableToMarkdown("Verdyx scan", row, headers=list(row), removeNull=True, url_keys=["Report"]))


# ── Commands ─────────────────────────────────────────────────────────────


def test_module(client):
    # Any well-formed hash proves the key works and can read.
    client.lookup(sha256="0" * 64)
    return "ok"


def not_found(client, value, kind, why=None):
    text = "Verdyx: {} hasn't been scanned by you or your team.".format(value) if why is None else "Verdyx: {}: {}".format(
        value, why)
    return CommandResults(readable_output=text, indicator=indicator(client, value, kind, None, why))


def file_command(client, args):
    out = []
    for value in argToList(args.get("file")):
        value = value.strip()
        if not re.match(r"^[0-9a-fA-F]{64}$", value):
            out.append(not_found(client, value, DBotScoreType.FILE, NO_SHA256))
            continue
        scan = client.lookup(sha256=value)
        if not scan:
            out.append(not_found(client, value, DBotScoreType.FILE))
            continue
        context = from_lookup(scan)
        out.append(result(context, scan, indicator(client, value, DBotScoreType.FILE, context)))
    return out


def split_links(value):
    """Links may hold commas, so text is split only where another link starts."""
    if isinstance(value, str) and not value.strip().startswith("["):
        value = re.split(r",(?=\s*https?://)", value, flags=re.I)
    return [v.strip() for v in argToList(value) if v.strip()]


def url_command(client, args):
    out = []
    for value in split_links(args.get("url")):
        try:
            scan = client.lookup(url=value)
        except DemistoException as e:
            # One odd link in a list shouldn't lose the others.
            if e.res is not None and e.res.status_code == 400:
                out.append(not_found(client, value, DBotScoreType.URL, "Not an http or https link Verdyx can look up."))
                continue
            raise
        if not scan:
            out.append(not_found(client, value, DBotScoreType.URL))
            continue
        context = from_lookup(scan)
        out.append(result(context, scan, indicator(client, value, DBotScoreType.URL, context)))
    return out


def submit_file(client, args):
    found = demisto.getFilePath(args["entry_id"])
    name = found.get("name") or "upload.bin"
    size = os.path.getsize(found["path"])
    if not size:
        raise DemistoException("The file is empty.")
    if size > MAX_FILE:
        raise DemistoException("The file is larger than the 100 MB limit.")
    with open(found["path"], "rb") as f:
        # The name goes in its own field too: some HTTP libraries encode a
        # non-English one in a form the API doesn't read.
        return client.submit({"filename": name}, {"file": (name, f, "application/octet-stream")})


def submit_url(client, args):
    link = args["url"].strip()
    if not re.match(r"^https?://", link, re.I):
        raise DemistoException("The link must start with http:// or https://.")
    return client.submit({"url": link})


def scan_command(client, args, name, submit):
    """Submits on the first run, then checks until the scan finishes."""
    interval = max(arg_to_number(args.get("interval_in_seconds")) or 30, 10)
    timeout = arg_to_number(args.get("timeout_in_seconds")) or 900

    def step(args, client):
        first = not args.get("scan_id")
        scan_id = submit(client, args) if first else args["scan_id"]
        if first:
            context, raw = {"ID": scan_id, "Status": "pending", "Verdict": "unknown"}, {}
        else:
            context, raw = load_scan(client, scan_id)
        if context["Status"] not in FINISHED:
            # The ID is in the context from the start, so a playbook that
            # times out can still read the scan later.
            partial = CommandResults(
                outputs_prefix="Verdyx.Scan", outputs_key_field="ID", outputs=context,
                readable_output="Verdyx is scanning. Scan ID: " + scan_id) if first else None
            return PollResult(response=None, continue_to_poll=True, args_for_next_run=dict(args, scan_id=scan_id),
                              partial_result=partial)
        return PollResult(response=result(context, raw, scanned_indicator(client, context)))

    return polling_function(name=name, interval=interval, timeout=timeout, requires_polling_arg=False)(step)(args, client)


def scanned_indicator(client, context):
    if context.get("URL"):
        return indicator(client, context["URL"], DBotScoreType.URL, context)
    if context.get("SHA256"):
        return indicator(client, context["SHA256"], DBotScoreType.FILE, context)
    return None


def scan_get_command(client, args):
    context, raw = load_scan(client, args["scan_id"].strip())
    if context["Status"] == "completed":
        raw["analyses"] = client.engines(context["ID"])
        context["Engines"] = [
            {"Name": (a.get("engine") or {}).get("name"), "Verdict": a.get("verdict"), "Vote": a.get("vote")}
            for a in raw["analyses"]]
    return result(context, raw, scanned_indicator(client, context))


def main():
    params, args, command = demisto.params(), demisto.args(), demisto.command()
    try:
        client = Client(
            base_url=params.get("url") or "https://api.verdyx.dev",
            api_key=(params.get("credentials") or {}).get("password") or "",
            verify=not argToBoolean(params.get("insecure") or False),
            proxy=argToBoolean(params.get("proxy") or False),
            team_id=params.get("team_id"),
            reliability=DBotScoreReliability.get_dbot_score_reliability_from_str(
                params.get("integrationReliability") or DBotScoreReliability.C),
        )
        if command == "test-module":
            return_results(test_module(client))
        elif command == "file":
            return_results(file_command(client, args))
        elif command == "url":
            return_results(url_command(client, args))
        elif command == "verdyx-file-scan":
            return_results(scan_command(client, args, command, submit_file))
        elif command == "verdyx-url-scan":
            return_results(scan_command(client, args, command, submit_url))
        elif command == "verdyx-scan-get":
            return_results(scan_get_command(client, args))
        else:
            raise NotImplementedError("Command {} isn't implemented.".format(command))
    except Exception as e:
        return_error("Verdyx: {}".format(e))


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
