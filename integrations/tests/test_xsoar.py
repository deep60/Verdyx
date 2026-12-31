"""The XSOAR integration against the stand-in API, with XSOAR's own library.

Needs XSOAR_LIB: a folder with CommonServerPython.py and demistomock.py from
github.com/demisto/content (the workflow fetches a pinned copy).
"""

import importlib
import json
import os
import re
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fake_api import KEY, FakeApi  # noqa: E402

LIB = os.environ.get("XSOAR_LIB")


class Exit(Exception):
    pass


_mount = None


def mount_http_too(session, prefix, adapter):
    """XSOAR's library sets up retries for https only; the stand-in is http."""
    _mount(session, prefix, adapter)
    if prefix == "https://":
        _mount(session, "http://", adapter)


@unittest.skipUnless(LIB, "XSOAR_LIB isn't set")
class XsoarTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.version_info >= (3, 12) and "distutils" not in sys.modules:
            # XSOAR's library still imports it; Python 3.12 dropped it.
            version = types.ModuleType("distutils.version")
            version.LooseVersion = type("LooseVersion", (), {
                "__init__": lambda s, v: setattr(s, "v", [int(x) for x in re.findall(r"\d+", v)]),
                "__ge__": lambda s, o: s.v >= o.v, "__lt__": lambda s, o: s.v < o.v})
            sys.modules["distutils"] = types.ModuleType("distutils")
            sys.modules["distutils.version"] = version
        sys.modules.setdefault("DemistoClassApiModule", types.ModuleType("DemistoClassApiModule"))
        sys.modules.setdefault("CommonServerUserPython", types.ModuleType("CommonServerUserPython"))
        sys.path[:0] = [LIB, os.path.join(HERE, "..", "xsoar")]
        global _mount
        import requests
        _mount = _mount or requests.Session.mount
        cls.demisto = importlib.import_module("demistomock")
        cls.verdyx = importlib.import_module("verdyx")

    def setUp(self):
        self.api = FakeApi()
        self.addCleanup(self.api.close)

    def run_command(self, command, args=None, key=KEY, **params):
        """What the server would receive: (results, error)."""
        params = dict({"url": self.api.url + "/", "credentials": {"password": key}}, **params)
        results, errors = [], []

        def fail(message, *a, **k):
            errors.append(message)
            raise Exit()

        d = self.demisto
        with mock.patch.multiple(
                d, params=lambda: params, args=lambda: dict(args or {}), command=lambda: command,
                results=results.append, demistoVersion=lambda: {"version": "6.10.0", "buildNumber": "1"},
                callingContext={"integration": True, "context": {"IntegrationBrand": "Verdyx"}}), \
                mock.patch.object(self.verdyx, "return_error", fail), \
                mock.patch("requests.Session.mount", mount_http_too):
            try:
                self.verdyx.main()
            except Exit:
                pass
        for r in results + errors:
            self.assertNotIn(KEY, json.dumps(r, default=str))
        return results, (errors or [None])[0]

    def score(self, entry):
        return next(v for k, v in entry["EntryContext"].items() if k.startswith("DBotScore"))[0]

    def scan_of(self, entry):
        return next(v for k, v in entry["EntryContext"].items() if k.startswith("Verdyx.Scan"))

    def poll(self, command, args):
        """Runs a scan command the way the server reruns it."""
        entries, seen = [], dict(args)
        for _ in range(5):
            results, error = self.run_command(command, seen)
            if error:
                return entries, error
            entries.append(results[0])
            nxt = results[0].get("PollingCommand")
            if not nxt:
                return entries, None
            self.assertEqual(nxt, command)
            seen = results[0]["PollingArgs"]
        self.fail("never finished")

    def test_the_connection_test_needs_a_working_key(self):
        self.assertEqual(self.run_command("test-module"), (["ok"], None))
        _, error = self.run_command("test-module", key="vdx_wrong")
        self.assertIn("revoked or expired", error)

    def test_file_scores(self):
        for content, score in ((b"EICAR", 3), (b"phish", 2), (b"fine", 1), (b"stuck", 0), (b"broken", 0), (b"novote", 0)):
            sha = self.api.add(content, "a.exe", done=True)["file_hash"]
            (entry,), error = self.run_command("file", {"file": sha})
            self.assertIsNone(error)
            dbot = self.score(entry)
            self.assertEqual((dbot["Score"], dbot["Indicator"], dbot["Type"], dbot["Vendor"]), (score, sha, "file", "Verdyx"), content)
            self.assertEqual(dbot["Reliability"], "C - Fairly reliable")
            files = next(v for k, v in entry["EntryContext"].items() if k.startswith("File("))
            self.assertEqual("Malicious" in files[0], score == 3)
        self.assertFalse([r for r in self.api.requests if r[1].endswith("/file")], "a lookup must not scan")

    def test_a_badly_pasted_key(self):
        self.assertEqual(self.run_command("test-module", key=" %s\n" % KEY), (["ok"], None))
        _, error = self.run_command("test-module", key=KEY + "\nX: y")
        self.assertIn("characters", error)
        self.assertNotIn(KEY, error)

    def test_a_link_with_a_comma_is_one_link(self):
        self.api.add(url="https://a.example/?x=1", done=True)
        results, _ = self.run_command("url", {"url": "https://a.example/?x=1,2"})
        self.assertEqual([self.score(r)["Score"] for r in results], [0], "a clean scan of another link")
        results, _ = self.run_command("url", {"url": '["https://a.example/?x=1", "https://b.example/"]'})
        self.assertEqual(len(results), 2)

    def test_empty_and_oversized_files_say_so(self):
        _, error = self.scan_file(b"")
        self.assertIn("empty", error)
        with mock.patch.object(self.verdyx, "MAX_FILE", 3):
            _, error = self.scan_file(b"four")
        self.assertIn("100 MB", error)
        self.assertEqual(self.api.requests, [])

    def test_unknown_files_and_other_hashes_are_unknown_not_clean(self):
        results, error = self.run_command("file", {"file": ["a" * 64, "b" * 32, "junk"]})
        self.assertIsNone(error)
        self.assertEqual([self.score(r)["Score"] for r in results], [0, 0, 0])
        self.assertEqual(self.score(results[0])["Message"], "No results found")
        self.assertIn("SHA-256 only", self.score(results[1])["Message"])
        self.assertEqual(len(self.api.requests), 1, "only the SHA-256 is worth asking about")

    def test_url_scores(self):
        self.api.add(url="https://malware.example/", done=True)
        results, error = self.run_command("url", {"url": "https://malware.example/,https://new.example/"})
        self.assertIsNone(error)
        self.assertEqual([self.score(r)["Score"] for r in results], [3, 0])
        self.assertNotIn("SHA256", self.scan_of(results[0]))

    def scan_file(self, content, name="invoice.exe"):
        path = os.path.join(self.tmp(), "stored")
        with open(path, "wb") as f:
            f.write(content)
        with mock.patch.object(self.demisto, "getFilePath", lambda _id: {"id": _id, "path": path, "name": name}):
            return self.poll("verdyx-file-scan", {"entry_id": "1@1"})

    def tmp(self):
        import tempfile
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return d.name

    def test_scans_a_file_once_and_waits(self):
        entries, error = self.scan_file(b"\r\nEICAR\r\n--x\x00\xff")
        self.assertIsNone(error)
        self.assertEqual(self.scan_of(entries[0])["Status"], "pending")
        done = self.scan_of(entries[-1])
        self.assertEqual((done["Verdict"], done["Status"], done["Filename"]), ("malicious", "completed", "invoice.exe"))
        self.assertEqual(self.scan_of(entries[0])["ID"], done["ID"])
        self.assertEqual(self.score(entries[-1])["Score"], 3)
        uploads = [r for r in self.api.requests if r[1].endswith("/submissions/file")]
        self.assertEqual(len(uploads), 1)
        import hashlib
        self.assertEqual(done["SHA256"], hashlib.sha256(b"\r\nEICAR\r\n--x\x00\xff").hexdigest())

    def test_a_non_english_name_survives(self):
        self.scan_file(b"hi", "Rechnung für Zoë.eml")
        body = next(r[3] for r in self.api.requests if r[1].endswith("/submissions/file"))
        self.assertIn(b'name="filename"\r\n\r\n' + "Rechnung für Zoë.eml".encode(), body)

    def test_a_failed_scan_is_unknown(self):
        entries, error = self.scan_file(b"broken")
        self.assertIsNone(error)
        self.assertEqual(self.scan_of(entries[-1])["Verdict"], "unknown")
        self.assertEqual(self.scan_of(entries[-1])["FailureReason"], "Could not read the file")
        self.assertEqual(self.score(entries[-1])["Score"], 0)

    def test_scans_a_link(self):
        entries, error = self.poll("verdyx-url-scan", {"url": "https://phish.example/?a=1&b=é"})
        self.assertIsNone(error)
        self.assertEqual(self.scan_of(entries[-1])["URL"], "https://phish.example/?a=1&b=é")
        self.assertEqual(self.score(entries[-1])["Score"], 2)
        _, error = self.run_command("verdyx-url-scan", {"url": "phish.example"})
        self.assertIn("http://", error)

    def test_a_refused_upload_isnt_repeated_but_a_busy_read_is(self):
        self.api.fail_next = [(503, {})]
        _, error = self.poll("verdyx-url-scan", {"url": "https://a.example/"})
        self.assertIn("503", error)
        self.assertIn("50 of 50 scans used", error)
        self.assertEqual(len(self.api.requests), 1)
        self.api.fail_next = [(429, {"Retry-After": "0"})]
        results, error = self.run_command("file", {"file": "a" * 64})
        self.assertIsNone(error)

    def test_gets_a_scan_with_its_engines(self):
        sid = self.api.add(b"EICAR", "a.exe", done=True)["id"]
        (entry,), error = self.run_command("verdyx-scan-get", {"scan_id": sid})
        self.assertIsNone(error)
        self.assertEqual(self.scan_of(entry)["Engines"], [{"Name": "ClamAV", "Verdict": "malicious", "Vote": "counted"}])
        _, error = self.run_command("verdyx-scan-get", {"scan_id": "00000000-0000-0000-0000-000000000000"})
        self.assertIn("not visible", error)

    def test_a_personal_key_can_save_to_a_team(self):
        self.run_command("verdyx-url-scan", {"url": "https://a.example/"}, team_id="team-1")
        self.assertEqual([s["team"] for s in self.api.scans.values()], ["team-1"])


if __name__ == "__main__":
    unittest.main()
