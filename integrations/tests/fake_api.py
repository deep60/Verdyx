"""A stand-in for the Verdyx API, with the JSON shapes of backend/api-gateway.

Content decides the verdict: "EICAR" or "malware" is malicious, "phish"
suspicious, "stuck" never finishes, "broken" fails, "novote" completes without
a verdict, anything else is clean. A scan is "analyzing" on its first poll.
"""

import hashlib
import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = "vdx_test"
WEB = "https://verdyx.dev"


class FakeApi:
    def __init__(self):
        self.scans = {}
        self.requests = []
        #: Statuses to answer first, before behaving, as [(status, headers)].
        self.fail_next = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                api.handle(self, b"")

            def do_POST(self):
                api.handle(self, self.rfile.read(int(self.headers.get("Content-Length") or 0)))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def handle(self, h, body):
        self.requests.append((h.command, h.path, dict(h.headers), body))

        def send(status, data, headers=()):
            raw = json.dumps(data).encode()
            h.send_response(status)
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", str(len(raw)))
            for k, v in dict(headers).items():
                h.send_header(k, v)
            h.end_headers()
            h.wfile.write(raw)

        if self.fail_next:
            status, headers = self.fail_next.pop(0)
            return send(status, {"error": "QUOTA_EXCEEDED", "message": "50 of 50 scans used", "status": status}, headers)
        if h.headers.get("X-API-Key") != KEY:
            return send(401, {"error": "Invalid API key", "status": 401})
        path = h.path[len("/api/v1"):] if h.path.startswith("/api/v1") else ""
        if h.command == "POST" and path == "/submissions/file":
            return self.submit(send, h.headers["Content-Type"], body)
        if h.command == "POST" and path == "/submissions/lookup":
            return self.lookup(send, json.loads(body))
        m = re.match(r"^/submissions/([0-9a-f-]{36})(/consensus|/analyses)?$", path)
        scan = m and self.scans.get(m.group(1))
        if h.command == "GET" and scan:
            if m.group(2) == "/consensus":
                if scan["novote"]:
                    return send(404, {"error": "Not found", "status": 404})
                return send(200, self.consensus(scan))
            if m.group(2) == "/analyses":
                return send(200, [{"verdict": scan["verdict"], "vote": "counted", "confidence": 90,
                                   "engine": {"name": "ClamAV", "type": "scanner"}}])
            scan["polls"] += 1
            if scan["polls"] > 1 and scan["end"]:
                scan["analysisStatus"] = scan["end"]
            return send(200, self.public(scan))
        return send(404, {"error": "Not found", "status": 404})

    def submit(self, send, ctype, body):
        boundary = re.search("boundary=(.+)", ctype).group(1).strip('"').encode()
        fields, name, data = {}, None, None
        for part in body.split(b"--" + boundary)[1:-1]:
            head, _, content = part[2:-2].partition(b"\r\n\r\n")
            head = head.decode()
            field = re.search(r'name="([^"]*)"', head).group(1)
            if field == "file":
                star = re.search(r"filename\*=[^'\r\n]*''([^;\r\n]*)", head)
                plain = re.search(r'filename="([^"]*)"', head)
                name, data = (plain or star).group(1), content
            else:
                fields[field] = content.decode()
        if data is None and "url" not in fields:
            return send(400, {"error": "Bad request", "status": 400})
        if data is not None and not data:
            return send(400, {"error": "Bad request", "status": 400})
        return send(200, self.add(data, name, fields.get("url"), fields.get("organizationId")))

    def add(self, data=None, name=None, url=None, team=None, done=False):
        """Stores a scan and returns the submit endpoint's answer."""
        text = url.encode() if data is None else data
        sid = str(uuid.uuid4())
        verdict = ("malicious" if b"EICAR" in text or b"malware" in text
                   else "suspicious" if b"phish" in text else "clean")
        end = None if b"stuck" in text else "failed" if b"broken" in text else "completed"
        self.scans[sid] = {
            "id": sid, "originalFilename": name or url, "fileHash": hashlib.sha256(text).hexdigest(), "url": url,
            "analysisStatus": end if done and end else "pending", "submissionType": "url" if url else "file",
            "failureReason": None, "verdict": verdict, "end": end, "polls": 0, "team": team,
            "novote": b"novote" in text,
        }
        scan = self.scans[sid]
        return {"id": sid, "original_filename": scan["originalFilename"], "file_hash": scan["fileHash"],
                "submission_type": scan["submissionType"], "analysis_status": "pending"}

    @staticmethod
    def public(scan):
        out = {k: scan[k] for k in ("id", "originalFilename", "fileHash", "url", "analysisStatus", "submissionType")}
        if out["analysisStatus"] == "pending" and scan["polls"]:
            out["analysisStatus"] = "analyzing"
        if out["analysisStatus"] == "failed":
            out["failureReason"] = "Could not read the file"
        return out

    @staticmethod
    def consensus(scan):
        v = scan["verdict"]
        return {"finalVerdict": v, "explanation": "1 of 1 voting engines said %s." % v, "maliciousVotes": int(v == "malicious"),
                "suspiciousVotes": int(v == "suspicious"), "cleanVotes": int(v == "clean"), "totalVotes": 1}

    def lookup(self, send, req):
        text = req.get("sha256")
        if text is not None and not re.match("^[0-9a-fA-F]{64}$", text):
            return send(400, {"error": "sha256 must be 64 hex characters; MD5 and SHA-1 aren't stored", "status": 400})
        found = [s for s in self.scans.values()
                 if (s["url"] == req["url"] if "url" in req else not s["url"] and s["fileHash"] == text.lower())]
        if not found:
            return send(200, {"found": False, "scan": None})
        s = found[-1]
        done = s["analysisStatus"] == "completed"
        c = self.consensus(s) if done and not s["novote"] else {}
        return send(200, {"found": True, "scan": {
            "submissionId": s["id"], "type": s["submissionType"], "sha256": None if s["url"] else s["fileHash"],
            "url": s["url"], "filename": None if s["url"] else s["originalFilename"], "status": s["analysisStatus"],
            "verdict": c.get("finalVerdict", "unknown"), "explanation": c.get("explanation"),
            "maliciousVotes": c.get("maliciousVotes", 0), "suspiciousVotes": c.get("suspiciousVotes", 0),
            "cleanVotes": c.get("cleanVotes", 0), "totalVotes": c.get("totalVotes", 0),
            "createdAt": "2026-12-01T10:00:00Z", "reportUrl": "%s/analysis/%s" % (WEB, s["id"])}})
