"""Splunk SOAR app for Verdyx (https://verdyx.dev)."""

import os
import re
import time
from urllib.parse import quote

import phantom.app as phantom
import phantom.rules as ph_rules
import requests
from phantom.app import ActionResult, BaseConnector

VERSION = "1.0.0"
VERDICTS = ("malicious", "suspicious", "clean")
FINISHED = ("completed", "failed")
MAX_FILE = 100 * 1024 * 1024
RETRY_STATUS = (429, 502, 503, 504)
HINTS = {
    401: "the API key is missing, revoked or expired",
    403: "the API key isn't allowed to do this; it needs the read and scan scopes",
    404: "not found, or not visible to this API key",
    413: "the file is larger than the 100 MB limit",
    429: "rate limited, or the team's scan quota is used up",
}


class VerdyxError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class VerdyxConnector(BaseConnector):
    def initialize(self):
        config = self.get_config()
        self._base = (config.get("base_url") or "https://api.verdyx.dev").rstrip("/") + "/api/v1"
        self._team_id = config.get("team_id")
        self._verify = config.get("verify_server_cert", True)
        self._headers = {"X-API-Key": config["api_key"].strip(), "Accept": "application/json",
                         "User-Agent": "verdyx-splunk-soar/" + VERSION}
        return phantom.APP_SUCCESS

    # ── HTTP ─────────────────────────────────────────────────────────────

    def _request(self, method, path, retry=True, timeout=60, **kwargs):
        """The parsed answer. Raises VerdyxError. Only requests that change nothing are retried."""
        # Checked here because the HTTP library quotes a bad header in its error.
        if not re.match(r"^[A-Za-z0-9_]+\Z", self._headers["X-API-Key"]):
            raise VerdyxError("The API key is empty or has characters a Verdyx key can't have. Paste it again.")
        attempts = 4 if retry else 1
        for attempt in range(1, attempts + 1):
            wait = 2 ** attempt
            try:
                res = requests.request(method, self._base + path, headers=self._headers, verify=self._verify,
                                       timeout=timeout, **kwargs)
            except requests.exceptions.RequestException as e:
                if attempt < attempts:
                    time.sleep(wait)
                    continue
                raise VerdyxError("Could not reach Verdyx: {}".format(e)) from None
            if res.status_code in RETRY_STATUS and attempt < attempts:
                asked = res.headers.get("Retry-After", "")
                time.sleep(min(int(asked), 60) if asked.isdigit() else wait)
                continue
            try:
                body = res.json()
            except ValueError:
                body = None
            if res.status_code >= 400:
                detail = body.get("message") or body.get("error") if isinstance(body, dict) else None
                text = ": ".join(str(p) for p in (HINTS.get(res.status_code), detail) if p) or "request failed"
                raise VerdyxError("Verdyx answered HTTP {}: {}".format(res.status_code, text), res.status_code)
            if body is None:
                raise VerdyxError("Verdyx sent an answer that isn't JSON. Check the server URL.")
            return body

    def _lookup(self, **what):
        return self._request("POST", "/submissions/lookup", json=what).get("scan")

    def _submit(self, fields, files=None):
        if self._team_id:
            fields["organizationId"] = self._team_id
        # Text fields go as (None, value) so a link is multipart too.
        parts = {k: (None, v) for k, v in fields.items()}
        parts.update(files or {})
        # Not retried: a retry after a lost answer could scan twice.
        return self._request("POST", "/submissions/file", retry=False, timeout=300, files=parts)["id"]

    # ── Results ──────────────────────────────────────────────────────────

    @staticmethod
    def _row(scan_id, status, details, consensus, report_url):
        """One result. Only a completed scan has a verdict: anything else is unknown, never clean."""
        verdict = str(consensus.get("finalVerdict") or "unknown").lower()
        verdict = "clean" if verdict == "benign" else verdict
        return {
            "scan_id": scan_id,
            "status": status,
            "verdict": verdict if status == "completed" and verdict in VERDICTS else "unknown",
            "explanation": consensus.get("explanation"),
            "malicious_votes": consensus.get("maliciousVotes") or 0,
            "suspicious_votes": consensus.get("suspiciousVotes") or 0,
            "clean_votes": consensus.get("cleanVotes") or 0,
            "total_votes": consensus.get("totalVotes") or 0,
            "type": details.get("type"),
            "sha256": details.get("sha256"),
            "filename": details.get("filename"),
            "url": details.get("url"),
            "report_url": report_url,
            "failure_reason": details.get("failureReason"),
        }

    def _load(self, scan_id):
        """A scan as it stands now."""
        path = "/submissions/" + quote(scan_id, safe="")
        raw = self._request("GET", path)
        status = str(raw.get("analysisStatus") or raw.get("status") or "pending").lower()
        consensus, engines = {}, []
        if status == "completed":
            try:
                consensus = self._request("GET", path + "/consensus")
            except VerdyxError as e:
                # Completed, but no engine gave an answer.
                if e.status != 404:
                    raise
            engines = self._request("GET", path + "/analyses")
        link = raw.get("url")
        details = {
            "type": raw.get("submissionType"),
            "url": link,
            # For a link the stored hash and name are of its text, not of a file.
            "sha256": None if link else raw.get("fileHash"),
            "filename": None if link else raw.get("originalFilename"),
            "failureReason": raw.get("failureReason"),
        }
        row = self._row(scan_id, status, details, consensus, "https://verdyx.dev/analysis/" + quote(scan_id, safe=""))
        row["engines"] = [{"name": (a.get("engine") or {}).get("name"), "verdict": a.get("verdict"), "vote": a.get("vote")}
                          for a in engines]
        return row

    @staticmethod
    def _finish(action_result, row):
        action_result.add_data(row)
        action_result.update_summary({"verdict": row["verdict"], "scan_id": row["scan_id"]})
        message = "Verdict: {}".format(row["verdict"])
        if row["status"] != "completed":
            message += " (scan {})".format(row["status"])
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _wait(self, action_result, scan_id, wait_time):
        action_result.update_summary({"scan_id": scan_id, "verdict": "unknown"})
        deadline = time.time() + wait_time
        delay = 5
        while True:
            row = self._load(scan_id)
            if row["status"] == "failed":
                action_result.add_data(row)
                return action_result.set_status(
                    phantom.APP_ERROR, "The scan failed: {}".format(row["failure_reason"] or "no reason given"))
            if row["status"] in FINISHED:
                return self._finish(action_result, row)
            left = deadline - time.time()
            if left <= 0:
                action_result.add_data(row)
                return action_result.set_status(
                    phantom.APP_ERROR,
                    "Still scanning after {} seconds. Read scan {} later with 'get report'.".format(int(wait_time), scan_id))
            self.send_progress("Scan {} is {}".format(scan_id, row["status"]))
            time.sleep(min(delay, left))
            delay = min(delay * 1.5, 20)

    # ── Actions ──────────────────────────────────────────────────────────

    def _test_connectivity(self, action_result, param):
        self.save_progress("Connecting to {}".format(self._base))
        # Any well-formed hash proves the key works and can read.
        self._lookup(sha256="0" * 64)
        self.save_progress("Test Connectivity Passed")
        return action_result.set_status(phantom.APP_SUCCESS)

    def _reputation(self, action_result, **what):
        scan = self._lookup(**what)
        if not scan:
            action_result.update_summary({"found": False, "verdict": "unknown"})
            return action_result.set_status(phantom.APP_SUCCESS, "Not scanned yet by you or your team")
        row = self._row(scan["submissionId"], scan["status"], scan, dict(scan, finalVerdict=scan.get("verdict")),
                        scan.get("reportUrl"))
        action_result.update_summary({"found": True})
        return self._finish(action_result, row)

    def _file_reputation(self, action_result, param):
        value = param["hash"].strip()
        if not re.match(r"^[0-9a-fA-F]{64}$", value):
            return action_result.set_status(phantom.APP_ERROR, "Verdyx looks up files by SHA-256 only")
        return self._reputation(action_result, sha256=value)

    def _url_reputation(self, action_result, param):
        return self._reputation(action_result, url=param["url"].strip())

    @staticmethod
    def _wait_time(param):
        try:
            seconds = int(param.get("wait_time", 600))
        except (TypeError, ValueError):
            raise VerdyxError("wait_time must be a number of seconds") from None
        if seconds < 0:
            raise VerdyxError("wait_time must be a number of seconds")
        return seconds

    def _detonate_file(self, action_result, param):
        wait_time = self._wait_time(param)
        ok, message, found = ph_rules.vault_info(vault_id=param["vault_id"], container_id=self.get_container_id())
        found = list(found or [])
        if not ok or not found:
            return action_result.set_status(phantom.APP_ERROR, "Couldn't find that file in the vault: {}".format(message))
        name = found[0].get("name") or "upload.bin"
        size = os.path.getsize(found[0]["path"])
        if not size:
            return action_result.set_status(phantom.APP_ERROR, "The file is empty")
        if size > MAX_FILE:
            return action_result.set_status(phantom.APP_ERROR, "The file is larger than the 100 MB limit")
        self.save_progress("Uploading {}".format(name))
        with open(found[0]["path"], "rb") as f:
            # The name goes in its own field too: some HTTP libraries encode a
            # non-English one in a form the API doesn't read.
            scan_id = self._submit({"filename": name}, {"file": (name, f, "application/octet-stream")})
        return self._wait(action_result, scan_id, wait_time)

    def _detonate_url(self, action_result, param):
        wait_time = self._wait_time(param)
        link = param["url"].strip()
        if not re.match(r"^https?://", link, re.I):
            return action_result.set_status(phantom.APP_ERROR, "The link must start with http:// or https://")
        return self._wait(action_result, self._submit({"url": link}), wait_time)

    def _get_report(self, action_result, param):
        return self._finish(action_result, self._load(param["scan_id"].strip()))

    def handle_action(self, param):
        actions = {
            "test_connectivity": self._test_connectivity,
            "file_reputation": self._file_reputation,
            "url_reputation": self._url_reputation,
            "detonate_file": self._detonate_file,
            "detonate_url": self._detonate_url,
            "get_report": self._get_report,
        }
        name = self.get_action_identifier()
        action_result = self.add_action_result(ActionResult(dict(param)))
        if name not in actions:
            return action_result.set_status(phantom.APP_ERROR, "Unknown action {}".format(name))
        try:
            return actions[name](action_result, param)
        except Exception as e:
            if name == "test_connectivity":
                self.save_progress("Test Connectivity Failed")
            return action_result.set_status(phantom.APP_ERROR, str(e))
