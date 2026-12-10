"""Tests for build_manifest.py:  python3 -m unittest benchmark/test_build_manifest.py"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_manifest  # noqa: E402


def item(sha, family=None, size=1000):
    return {"sha256_hash": sha, "signature": family, "file_size": size, "first_seen": "2026-12-01"}


def fake_query(data):
    def query(_key, **params):
        rows = data.get(params["file_type"])
        return {"query_status": "ok", "data": rows} if rows else {"query_status": "no_results"}
    return query


def run(argv, data):
    out = io.StringIO()
    with mock.patch.object(build_manifest, "query", fake_query(data)), \
         mock.patch.object(sys, "argv", ["build_manifest.py", *argv]), \
         mock.patch.dict(os.environ, {"ABUSE_CH_API_KEY": "k"}), \
         redirect_stdout(out):
        build_manifest.main()
    return json.loads(out.getvalue())


class ExtendTest(unittest.TestCase):
    def test_keeps_existing_samples_and_tops_up_to_quota(self):
        old = {
            "version": 1,
            "created": "2026-11-04",
            "malicious": [
                {"sha256": "p1", "label": "malicious", "category": "pdf", "file_type": "pdf",
                 "family": "unknown", "size": 1, "first_seen": None, "source": "MalwareBazaar"},
            ],
            "clean_sources": [{"name": "kept", "url": "https://example.invalid/kept.zip"}],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(old, f)
        try:
            pdfs = [item("p1")] + [item(f"p{i}") for i in range(2, 80)]
            new = run(["--extend", f.name], {"pdf": pdfs, "zip": [item("z1", "Formbook")]})
        finally:
            os.unlink(f.name)

        shas = [s["sha256"] for s in new["malicious"]]
        self.assertEqual(shas[0], "p1", "old samples come first, unchanged")
        self.assertEqual(len(shas), len(set(shas)), "no duplicates")
        pdf = [s for s in new["malicious"] if s["file_type"] == "pdf"]
        # Unnamed PDFs are capped at half the quota (25), counting the one kept.
        self.assertEqual(len(pdf), 25)
        archive = [s for s in new["malicious"] if s["category"] == "archive"]
        self.assertEqual([s["sha256"] for s in archive], ["z1"])
        self.assertEqual(new["created"], "2026-11-04")
        self.assertIn("extended", new)
        names = [c["name"] for c in new["clean_sources"]]
        self.assertEqual(names[0], "kept")
        self.assertIn("archive-7zip-26.06-extra", names)

    def test_unnamed_cap_is_per_category(self):
        data = {"pdf": [item(f"p{i}") for i in range(30)], "apk": [item(f"a{i}") for i in range(30)]}
        new = run([], data)
        counts = {}
        for s in new["malicious"]:
            counts[s["category"]] = counts.get(s["category"], 0) + 1
        self.assertEqual(counts, {"pdf": 25, "apk": 25})


class CleanSourcesTest(unittest.TestCase):
    def test_names_unique_and_single_files_pinned(self):
        names = [c["name"] for c in build_manifest.CLEAN_SOURCES]
        self.assertEqual(len(names), len(set(names)))
        for c in build_manifest.CLEAN_SOURCES:
            if c.get("into") in ("pdf-documents", "archives"):
                self.assertRegex(c.get("sha256", ""), r"^[0-9a-f]{64}$", c["name"])
                self.assertIn("ext", c)

    def test_committed_manifest_has_every_clean_source(self):
        manifest = json.loads((Path(__file__).parent / "manifest.json").read_text())
        have = {c["name"] for c in manifest["clean_sources"]}
        self.assertEqual(have, {c["name"] for c in build_manifest.CLEAN_SOURCES})


if __name__ == "__main__":
    unittest.main()
