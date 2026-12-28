"""Builds the Tines story. Run ../build.py, not this.

Three lanes, each started by a plain step to edit or connect to your own
trigger: check a hash, check a link and scan it if it's new, scan a file.
There's no webhook, because a shipped story would give every customer the same
webhook secret.
"""

import hashlib
import json

API = "https://api.verdyx.dev/api/v1"
#: Stop waiting for a scan after this long.
MAX_MINUTES = 20
HEADERS = {"X-API-Key": "<<CREDENTIAL.verdyx_api_key>>", "User-Agent": "verdyx-tines/1.0.0"}


def guid(text):
    return hashlib.md5(("verdyx-tines:" + text).encode()).hexdigest()


def error(*steps):
    """Why a request was refused, or empty."""
    return '=DEFAULT(%s, "")' % ", ".join("%s.body.%s" % (s, k) for s in steps for k in ("message", "error"))


ORIGIN = "cloud:%s:%s" % (guid("tenant"), guid("story"))


class Story:
    def __init__(self):
        self.agents, self.links, self.layout, self.index = [], [], {}, {}

    def add(self, kind, name, options, at, after=(), description=None):
        agent = {
            "type": "Agents::%sAgent" % kind, "name": name, "disabled": False, "description": description,
            "guid": guid(name), "origin_story_identifier": ORIGIN, "options": options,
            "reporting": {"time_saved_value": 0, "time_saved_unit": "minutes"},
            "monitoring": {"monitor_all_events": False, "monitor_failures": False, "monitor_no_events_emitted": None},
            "template": {"created_from_template_guid": None, "created_from_template_version": None},
            "width": None,
        }
        if kind != "Trigger":
            agent["schedule"] = None
        self.index[name] = len(self.agents)
        self.agents.append(agent)
        self.layout[agent["guid"]] = list(at)
        for source in after:
            self.link(source, name)

    def link(self, source, receiver):
        self.links.append({"source": self.index[source], "receiver": self.index[receiver]})

    def step(self, name, payload, at, after=(), description=None):
        self.add("EventTransformation", name, {"mode": "message_only", "loop": False, "payload": payload}, at, after, description)

    def when(self, name, path, value, at, after, rule="field==value", also=()):
        rules = [{"type": rule, "value": value, "path": path}]
        rules += [{"type": "field==value", "value": v, "path": p} for p, v in also]
        self.add("Trigger", name, {"rules": rules}, at, after)

    def read(self, name, method, path, at, after, payload=None):
        """A request that changes nothing, so it's retried when Verdyx is busy."""
        options = {"url": API + path, "content_type": "application_json", "method": method, "headers": HEADERS,
                   "retry_on_status": ["429", "502-504"], "retries": 5, "timeout": 60, "emit_failure_event": "Always"}
        if payload:
            options["payload"] = payload
        self.add("HTTPRequest", name, options, at, after)

    def scan(self, what, payload, x, y, after):
        """Uploads, waits for the scan and gets its verdict. Returns the steps a result can follow."""
        w = what.lower()
        send, started, wait, get, state = ("Scan " + w, "%s scan started" % what, "Wait for %s scan" % w,
                                           "Get %s scan" % w, "%s scan state" % what)
        # Not retried: a retry after a lost answer could scan twice.
        self.add("HTTPRequest", send, {"url": API + "/submissions/file", "content_type": "data", "method": "post",
                                       "payload": payload, "headers": HEADERS, "timeout": 300,
                                       "emit_failure_event": "Always"}, (x, y), after)
        self.when(started, "<<IS_PRESENT(scan_%s.body.id)>>" % w, "true", (x, y + 90), [send])
        self.when("%s scan refused" % what, "<<IS_PRESENT(scan_%s.body.id)>>" % w, "false", (x + 480, y + 90), [send])
        self.add("EventTransformation", wait, {"mode": "delay", "seconds": "15"}, (x, y + 180), [started])
        self.read(get, "get", "/submissions/<<scan_%s.body.id>>" % w, (x, y + 270), [wait])
        status = "get_%s_scan.body.analysisStatus" % w
        self.step(state, {"state": (
            '=IF({s} = "completed", "done", IF({s} = "failed", "stopped", '
            'IF(DATE_DIFF(scan_{w}.body.created_at, NOW()).minutes > {m}, "stopped", "waiting")))'
        ).format(s=status, w=w, m=MAX_MINUTES)}, (x, y + 360), [get])
        path = "<<%s_scan_state.state>>" % w
        self.when("%s still scanning" % what, path, "waiting", (x - 240, y + 450), [state])
        self.link("%s still scanning" % what, wait)
        self.when("%s scan done" % what, path, "done", (x, y + 450), [state])
        self.when("%s scan stopped" % what, path, "stopped", (x + 240, y + 450), [state])
        self.read("Get %s verdict" % w, "get", "/submissions/<<scan_%s.body.id>>/consensus" % w, (x, y + 540),
                  ["%s scan done" % what])
        return ["Get %s verdict" % w, "%s scan stopped" % what, "%s scan refused" % what]


def build():
    s = Story()
    edit = "Edit this value, or connect your own trigger here and point the value at its event."

    s.step("Hash to check", {"sha256": "0" * 64}, (0, 0), description=edit + " Only SHA-256 is supported.")
    s.read("Look up hash", "post", "/submissions/lookup", (0, 90), ["Hash to check"], {"sha256": "<<hash_to_check.sha256>>"})
    s.step("Hash result", {
        "found": "=look_up_hash.body.found",
        "verdict": '=DEFAULT(look_up_hash.body.scan.verdict, "unknown")',
        "explanation": "=look_up_hash.body.scan.explanation",
        "report_url": "=look_up_hash.body.scan.reportUrl",
        "error": error("look_up_hash"),
    }, (0, 180), ["Look up hash"], "verdict is malicious, suspicious, clean or unknown.")

    s.step("Link to check", {"url": "https://example.com/"}, (600, 0), description=edit)
    s.read("Look up link", "post", "/submissions/lookup", (600, 90), ["Link to check"], {"url": "<<link_to_check.url>>"})
    known = '<<IF(DEFAULT(look_up_link.body.scan.verdict, "unknown") = "unknown", "new", "known")>>'
    answered = [("<<look_up_link.status>>", "200")]
    s.when("Link already scanned", known, "known", (840, 180), ["Look up link"], also=answered)
    s.when("Link is new", known, "new", (600, 180), ["Look up link"], also=answered)
    # A refused lookup says nothing about the link, so it must not start a scan.
    s.when("Link lookup refused", "<<look_up_link.status>>", "200", (1320, 180), ["Look up link"], rule="field!=value")
    ends = s.scan("Link", {"url": "<<link_to_check.url>>"}, 600, 270, ["Link is new"])
    s.step("Link result", {
        "url": "=link_to_check.url",
        "scan_id": "=DEFAULT(scan_link.body.id, look_up_link.body.scan.submissionId)",
        "verdict": '=DEFAULT(get_link_verdict.body.finalVerdict, look_up_link.body.scan.verdict, "unknown")',
        "explanation": '=DEFAULT(get_link_verdict.body.explanation, look_up_link.body.scan.explanation, "")',
        "report_url": "https://verdyx.dev/analysis/<<DEFAULT(scan_link.body.id, look_up_link.body.scan.submissionId)>>",
        "error": error("look_up_link", "scan_link"),
    }, (600, 900), ends + ["Link already scanned", "Link lookup refused"],
        "verdict is malicious, suspicious, clean or unknown. Unknown means no verdict yet, not safe.")

    s.step("File to scan", {"filename": "hello.txt", "base64": "SGVsbG8gZnJvbSBUaW5lcw=="}, (1800, 0),
           description=edit + " The file goes in as base64. Name an email .eml to scan its attachments and links.")
    ends = s.scan("File", {
        # The name goes first in its own field too, for names that aren't English.
        "filename": "<<file_to_scan.filename>>",
        "file": {"contents": "<<BASE64_DECODE(file_to_scan.base64)>>", "filename": "<<file_to_scan.filename>>"},
    }, 1800, 90, ["File to scan"])
    s.step("File result", {
        "filename": "=file_to_scan.filename",
        "sha256": "=scan_file.body.file_hash",
        "scan_id": "=scan_file.body.id",
        "verdict": '=DEFAULT(get_file_verdict.body.finalVerdict, "unknown")',
        "explanation": '=DEFAULT(get_file_verdict.body.explanation, "")',
        "report_url": "https://verdyx.dev/analysis/<<scan_file.body.id>>",
        "error": error("scan_file"),
    }, (1800, 720), ends, "verdict is malicious, suspicious, clean or unknown. Unknown means no verdict yet, not safe.")

    return {
        "schema_version": 27, "standard_lib_version": 85, "action_runtime_version": 64,
        "name": "Verdyx",
        "description": "Check hashes, links and files with Verdyx. Needs a text credential named verdyx_api_key. "
                       "Guide: https://github.com/deep60/Verdyx/blob/main/docs/integrations/tines.md",
        "guid": guid("story"), "slug": "verdyx", "agents": s.agents, "diagram_notes": [], "links": s.links,
        "diagram_layout": json.dumps(s.layout), "story_library_metadata": {}, "monitor_failures": False,
        "synchronous_webhooks_enabled": False, "integrations": [], "parent_only_send_to_story": False,
        "keep_events_for": 86400, "reporting_status": True, "send_to_story_enabled": False, "entry_agent_guid": None,
        "exit_agent_guids": [], "api_entry_action_guids": [], "api_exit_action_guids": [], "send_to_story_access": None,
        "send_to_story_access_source": 0, "send_to_story_skill_use_requires_confirmation": True, "pages": [], "tags": [],
        "time_saved_unit": "minutes", "time_saved_value": 0, "origin_story_identifier": ORIGIN,
        "integration_product": None, "integration_vendor": None, "llm_product_instructions": "", "send_to_stories": [],
        "exported_at": "2026-12-28T00:00:00Z", "icon": ":shield:",
    }
