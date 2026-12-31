"""The Splunk SOAR connector against the stand-in API.

Splunk doesn't publish the phantom modules, so they're stubbed here with only
what the connector uses. This doesn't prove the app installs.
"""

import importlib
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

import requests  # noqa: F401  Loaded before load() below, which undoes imports made inside it.

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "splunk-soar")
sys.path[:0] = [HERE, APP]
from fake_api import KEY, FakeApi  # noqa: E402


class ActionResult:
    def __init__(self, param):
        self.param, self.data, self.summary, self.status, self.message = param, [], {}, None, ""

    def add_data(self, row):
        self.data.append(row)

    def update_summary(self, more):
        self.summary.update(more)
        return self.summary

    def set_status(self, status, message="", _exception=None):
        self.status, self.message = status, message
        return status


class BaseConnector:
    def __init__(self):
        self.results, self.progress = [], []

    def get_config(self):
        return self.config

    def get_action_identifier(self):
        return self.identifier

    def get_container_id(self):
        return 7

    def add_action_result(self, result):
        self.results.append(result)
        return result

    def save_progress(self, text):
        self.progress.append(text)

    send_progress = save_progress


def load():
    app = types.ModuleType("phantom.app")
    app.ActionResult, app.BaseConnector, app.APP_SUCCESS, app.APP_ERROR = ActionResult, BaseConnector, True, False
    rules = types.ModuleType("phantom.rules")
    rules.vault_info = lambda **k: (False, "none", [])
    phantom = types.ModuleType("phantom")
    phantom.app, phantom.rules = app, rules
    with mock.patch.dict(sys.modules, {"phantom": phantom, "phantom.app": app, "phantom.rules": rules}):
        return importlib.import_module("verdyx_connector")


connector = load()
with open(os.path.join(APP, "verdyx.json")) as f:
    MANIFEST = json.load(f)


def paths(value, prefix):
    """Every data path in a result, the way SOAR names them."""
    if isinstance(value, dict):
        return {p for k, v in value.items() for p in paths(v, prefix + "." + k)}
    if isinstance(value, list):
        return {p for v in value for p in paths(v, prefix + ".*")}
    return {prefix}


class SplunkSoarTest(unittest.TestCase):
    def setUp(self):
        self.api = FakeApi()
        self.addCleanup(self.api.close)
        self.slept = []
        patch = mock.patch.object(connector.time, "sleep", self.slept.append)
        patch.start()
        self.addCleanup(patch.stop)

    def run_action(self, identifier, param=None, key=KEY, **config):
        c = connector.VerdyxConnector()
        c.identifier = identifier
        c.config = dict({"base_url": self.api.url, "api_key": key}, **config)
        self.assertTrue(c.initialize())
        c.handle_action(param or {})
        (r,) = c.results
        self.assertNotIn(KEY, json.dumps([r.data, r.summary, r.message, c.progress]))
        declared = {o["data_path"] for a in MANIFEST["actions"] if a["identifier"] == identifier for o in a["output"]}
        used = paths(r.data, "action_result.data") | paths(r.summary, "action_result.summary")
        self.assertLessEqual({p for p in used if p.count(".") > 1}, declared, "every output is declared")
        return r

    def test_the_connection_test_needs_a_working_key(self):
        self.assertTrue(self.run_action("test_connectivity").status)
        r = self.run_action("test_connectivity", key="vdx_wrong")
        self.assertFalse(r.status)
        self.assertIn("revoked or expired", r.message)

    def test_a_badly_pasted_key(self):
        self.assertTrue(self.run_action("test_connectivity", key=" %s\n" % KEY).status)
        r = self.run_action("test_connectivity", key=KEY + "\nX: y")
        self.assertFalse(r.status)
        self.assertIn("characters", r.message)

    def test_empty_and_oversized_files_say_so(self):
        self.assertIn("empty", self.detonate(b"").message)
        with mock.patch.object(connector, "MAX_FILE", 3):
            self.assertIn("100 MB", self.detonate(b"four").message)
        self.assertEqual(self.api.requests, [])

    def test_zero_wait_checks_once(self):
        r = self.detonate(b"fine", wait_time=0)
        self.assertEqual((r.status, self.slept), (False, []))

    def test_file_reputation(self):
        for content, verdict in ((b"EICAR", "malicious"), (b"phish", "suspicious"), (b"fine", "clean"),
                                 (b"stuck", "unknown"), (b"broken", "unknown"), (b"novote", "unknown")):
            sha = self.api.add(content, "a.exe", done=True)["file_hash"]
            r = self.run_action("file_reputation", {"hash": sha.upper()})
            self.assertEqual((r.status, r.summary["verdict"], r.summary["found"]), (True, verdict, True), content)
        r = self.run_action("file_reputation", {"hash": "a" * 64})
        self.assertEqual((r.status, r.summary), (True, {"found": False, "verdict": "unknown"}))
        self.assertFalse(self.run_action("file_reputation", {"hash": "b" * 32}).status)
        self.assertFalse([q for q in self.api.requests if q[1].endswith("/file")], "a lookup must not scan")

    def test_url_reputation(self):
        self.api.add(url="https://malware.example/", done=True)
        r = self.run_action("url_reputation", {"url": " https://malware.example/ "})
        self.assertEqual(r.summary["verdict"], "malicious")
        self.assertIsNone(r.data[0]["sha256"])

    def detonate(self, content, name="invoice.exe", **param):
        with tempfile.NamedTemporaryFile() as f:
            f.write(content)
            f.flush()
            info = (True, "ok", iter([{"path": f.name, "name": name}]))
            with mock.patch.object(connector.ph_rules, "vault_info", lambda **k: info):
                return self.run_action("detonate_file", dict({"vault_id": "v"}, **param))

    def test_detonates_a_file(self):
        r = self.detonate(b"\r\nEICAR\x00\xff", "Rechnung für Zoë.eml")
        self.assertEqual((r.status, r.summary["verdict"]), (True, "malicious"))
        self.assertEqual(r.data[0]["engines"], [{"name": "ClamAV", "verdict": "malicious", "vote": "counted"}])
        body = next(q[3] for q in self.api.requests if q[1].endswith("/submissions/file"))
        self.assertIn(b'name="filename"\r\n\r\n' + "Rechnung für Zoë.eml".encode(), body)
        self.assertIn(b"\r\n\r\n\r\nEICAR\x00\xff\r\n", body)

    def test_a_failed_scan_fails_the_action(self):
        r = self.detonate(b"broken")
        self.assertEqual((r.status, r.summary["verdict"]), (False, "unknown"))
        self.assertIn("Could not read the file", r.message)

    def test_a_slow_scan_keeps_its_id(self):
        clock = [0]
        with mock.patch.object(connector.time, "time", lambda: clock[0]), \
                mock.patch.object(connector.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)):
            r = self.detonate(b"stuck", wait_time=60)
        self.assertFalse(r.status)
        self.assertIn(r.summary["scan_id"], self.api.scans)
        self.assertIn("get report", r.message)
        self.assertEqual(clock[0], 60)

    def test_a_file_missing_from_the_vault(self):
        r = self.run_action("detonate_file", {"vault_id": "nope"})
        self.assertFalse(r.status)
        self.assertEqual(self.api.requests, [])

    def test_detonates_a_link_for_a_team(self):
        r = self.run_action("detonate_url", {"url": "https://phish.example/?a=1&b=é"}, team_id="team-1")
        self.assertEqual((r.summary["verdict"], r.data[0]["url"]), ("suspicious", "https://phish.example/?a=1&b=é"))
        self.assertEqual([s["team"] for s in self.api.scans.values()], ["team-1"])
        self.assertFalse(self.run_action("detonate_url", {"url": "phish.example"}).status)

    def test_reads_are_retried_and_uploads_arent(self):
        self.api.fail_next = [(429, {"Retry-After": "9999"}), (503, {})]
        self.assertTrue(self.run_action("file_reputation", {"hash": "a" * 64}).status)
        self.assertEqual(self.slept, [60, 4])
        self.api.requests.clear()
        self.api.fail_next = [(503, {})]
        r = self.run_action("detonate_url", {"url": "https://a.example/"})
        self.assertFalse(r.status)
        self.assertIn("50 of 50 scans used", r.message)
        self.assertEqual(len(self.api.requests), 1)

    def test_get_report(self):
        r = self.run_action("get_report", {"scan_id": self.api.add(b"EICAR", "a.exe", done=True)["id"]})
        self.assertEqual((r.status, r.summary["verdict"]), (True, "malicious"))
        self.assertFalse(self.run_action("get_report", {"scan_id": "00000000-0000-0000-0000-000000000000"}).status)

    def test_the_manifest_matches_the_code(self):
        ids = {a["identifier"] for a in MANIFEST["actions"]}
        for i in ids:
            self.assertTrue(hasattr(connector.VerdyxConnector, "_" + i), i)
        self.assertEqual(MANIFEST["app_version"], connector.VERSION)
        for name in (MANIFEST["main_module"], MANIFEST["logo"], MANIFEST["logo_dark"]):
            self.assertTrue(os.path.exists(os.path.join(APP, name)), name)


if __name__ == "__main__":
    unittest.main()
