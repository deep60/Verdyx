"""The downloadable files: complete, consistent and free of secrets."""

import ast
import io
import json
import re
import sys
import tarfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import build  # noqa: E402

STORY = json.loads(build.tines())
NAME = {i: re.sub(r"[^a-z0-9]+", "_", a["name"].lower()).strip("_") for i, a in enumerate(STORY["agents"])}


def upstream(i):
    """Actions whose results an action's event can hold."""
    seen, todo = set(), [i]
    while todo:
        n = todo.pop()
        for link in STORY["links"]:
            if link["receiver"] == n and link["source"] not in seen:
                seen.add(link["source"])
                todo.append(link["source"])
    return {NAME[s] for s in seen}


class TinesStory(unittest.TestCase):
    def agent(self, name):
        return next(a for a in STORY["agents"] if a["name"] == name)

    def test_every_reference_is_to_an_earlier_action(self):
        self.assertEqual(len(set(NAME.values())), len(NAME))
        for i, a in enumerate(STORY["agents"]):
            text = json.dumps(a["options"])
            formulas = re.findall(r"<<(.*?)>>", text) + re.findall(r'"=((?:[^"\\]|\\.)*)"', text)
            refs = set()
            for f in formulas:
                f = re.sub(r'\\"[^"\\]*\\"', "", f)
                refs |= set(re.findall(r"(?<![\w.)])([a-z][a-z0-9_]*)\.", f))
                self.assertEqual(f.count("("), f.count(")"), f)
            self.assertLessEqual(refs, upstream(i), a["name"])

    def test_the_layout_and_ids_are_complete(self):
        guids = [a["guid"] for a in STORY["agents"]]
        self.assertEqual(len(set(guids)), len(guids))
        self.assertEqual(set(json.loads(STORY["diagram_layout"])), set(guids))
        starts = [NAME[i] for i in NAME if not upstream(i)]
        self.assertEqual(starts, ["hash_to_check", "link_to_check", "file_to_scan"])

    def test_waiting_ends(self):
        for w in ("Link", "File"):
            state = self.agent(w + " scan state")["options"]["payload"]["state"]
            self.assertIn("minutes > 20", state)

    def test_a_refused_request_ends_in_a_result_not_a_scan(self):
        def rules(name):
            return [(r["type"], r["path"], r["value"]) for r in self.agent(name)["options"]["rules"]]
        self.assertIn(("field==value", "<<look_up_link.status>>", "200"), rules("Link is new"))
        self.assertEqual(rules("Link lookup refused"), [("field!=value", "<<look_up_link.status>>", "200")])
        result = [i for i, a in enumerate(STORY["agents"]) if a["name"] == "Link result"][0]
        into = {STORY["agents"][k["source"]]["name"] for k in STORY["links"] if k["receiver"] == result}
        self.assertLessEqual({"Link lookup refused", "Link scan refused"}, into)
        for name in ("Hash result", "Link result", "File result"):
            self.assertIn("error", self.agent(name)["options"]["payload"])
        for a in STORY["agents"]:
            if a["type"] == "Agents::HTTPRequestAgent":
                self.assertEqual(a["options"]["emit_failure_event"], "Always", a["name"])

    def test_requests_go_only_to_verdyx_and_uploads_arent_retried(self):
        for a in STORY["agents"]:
            if a["type"] == "Agents::HTTPRequestAgent":
                o = a["options"]
                self.assertTrue(o["url"].startswith("https://api.verdyx.dev/api/v1/"))
                self.assertEqual(o["headers"]["X-API-Key"], "<<CREDENTIAL.verdyx_api_key>>")
                self.assertEqual("retry_on_status" in o, not o["url"].endswith("/file"))
        self.assertNotIn("Agents::WebhookAgent", {a["type"] for a in STORY["agents"]})


class Xsoar(unittest.TestCase):
    unified = yaml.safe_load(build.xsoar())

    def test_the_code_is_inside_and_parses(self):
        ast.parse(self.unified["script"]["script"])
        self.assertTrue(self.unified["image"].startswith("data:image/png;base64,"))
        self.assertLess(len(self.unified["image"]), 14_000)
        self.assertNotIn(b"&id0", build.xsoar())

    def test_every_command_is_handled(self):
        code = self.unified["script"]["script"]
        for c in self.unified["script"]["commands"]:
            self.assertIn('command == "%s"' % c["name"], code)


class Splunk(unittest.TestCase):
    def test_one_folder_with_everything_the_manifest_names(self):
        with tarfile.open(fileobj=io.BytesIO(build.splunk())) as tar:
            names = set(tar.getnames())
        app = json.loads((ROOT / "splunk-soar/verdyx.json").read_text())
        self.assertLessEqual({"verdyx/" + app[k] for k in ("main_module", "logo", "logo_dark")} | {"verdyx/verdyx.json"}, names)


class NoSecrets(unittest.TestCase):
    def test_no_keys_in_any_download(self):
        for data in (build.xsoar(), build.splunk(), build.tines()):
            self.assertNotRegex(data.decode("utf-8", "replace"), r"vdx_[A-Za-z0-9]{8,}")


if __name__ == "__main__":
    unittest.main()
