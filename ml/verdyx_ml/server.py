"""HTTP service that scores Windows programs and URLs with the trained models.

    GET  /health         status, version and quality gate of each model
    POST /v1/pe/score    body: the file's raw bytes (application/octet-stream).
                         With a family model in the bundle, a flagged file's
                         answer has "family": its likely malware family, or
                         null when the family model isn't confident.
    POST /v1/url/score   body: JSON {"url", "final_url", "redirects", "html"}
    POST /v1/pe/features body: the file's raw bytes. Answers the EMBER2024
                         feature vector (NaN as null) and its layout id, for
                         analyst feedback. Needs no model.

Only the analysis engine calls this, over the internal Docker network; the
port is never published. Built on the standard library's HTTP server to keep
the memory footprint small on a 1 GB box.

Environment:
    ML_PE_BUNDLE_DIR   PE model bundle directory (default /models/pe)
    ML_URL_BUNDLE_DIR  URL model bundle directory (default /models/url)
    ML_HOST, ML_PORT   bind address (default 0.0.0.0:8090)
    ML_MAX_BYTES       largest file accepted (default 64 MiB)
    ML_MAX_CONCURRENT  files scored at once (default 2; bounds memory)
    ML_SERVICE_TOKEN   if set, callers must send it as X-Verdyx-ML-Token
"""

from __future__ import annotations

import hmac
import json
import logging
import math
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import numpy as np

from . import __version__
from .bundle import MODEL_FILE, BundleMeta, read_calibration, read_meta
from .explain import explain
from .family import load_family
from .featureset import featureset_id
from .pe_features import PE_FEATURES, extract
from .url_features import URL_FEATURES
from .url_features import extract as extract_url

log = logging.getLogger("verdyx_ml")

# 512 KB of HTML, in JSON. Escaping can grow it up to 6x (a control byte
# becomes \u0000), plus the URLs: the limit is the worst case, so no real
# page is refused for how it encodes.
URL_MAX_BYTES = 3_500 * 1024
MAX_REDIRECTS = 20


def _verdict(raw: float, t) -> str:
    if raw >= t.malicious:
        return "malicious"
    if raw >= t.suspicious:
        return "suspicious"
    return "benign"


def _thresholds(t) -> dict:
    return {
        "malicious": t.malicious,
        "suspicious": t.suspicious,
        "malicious_fpr_target": t.malicious_fpr_target,
        "suspicious_fpr_target": t.suspicious_fpr_target,
    }


def _status(meta: BundleMeta) -> dict[str, Any]:
    ev = meta.raw.get("evaluation", {}).get("test", {})
    mal = ev.get("at_malicious_threshold", {})
    return {
        "model_version": meta.version,
        "quality_gate_passed": meta.quality_gate_passed,
        "trained_at": meta.raw.get("created_at"),
        "test_auc": ev.get("auc"),
        "test_detection_rate": mal.get("tpr"),
        "test_false_positive_rate": mal.get("fpr"),
        "test_ece": ev.get("ece"),
    }


class PeModel:
    """A loaded bundle: LightGBM booster, calibration and thresholds."""

    def __init__(self, bundle_dir: Path):
        import lightgbm as lgb

        self.dir = bundle_dir
        self.meta: BundleMeta = read_meta(bundle_dir)
        self.calibrate = read_calibration(bundle_dir)
        self.booster = lgb.Booster(model_file=str(bundle_dir / MODEL_FILE))
        self.thresholds = self.meta.thresholds
        self.family, self.family_error = load_family(bundle_dir)

    def _family(self, verdict: str, x: np.ndarray) -> dict[str, Any] | None:
        """The likely family, only for a file the model flagged."""
        if self.family is None or verdict not in ("malicious", "suspicious"):
            return None
        try:
            return self.family.guess(x)
        except Exception:
            log.exception("family model failed; scoring without it")
            return None

    def score(self, data: bytes) -> dict[str, Any]:
        started = time.perf_counter()
        ext = extract(data)
        if not ext.is_pe:
            return {
                "applicable": False,
                "reason": "not a Windows PE file (pefile could not parse it)",
                "model_version": self.meta.version,
            }
        x = ext.vector.reshape(1, -1)
        raw = float(self.booster.predict(x)[0])
        contrib = self.booster.predict(x, pred_contrib=True)[0]
        prob = float(self.calibrate(raw))
        verdict = _verdict(raw, self.thresholds)
        out = {
            "applicable": True,
            "verdict": verdict,
            "probability": round(prob, 6),
            "raw_score": round(raw, 6),
            "thresholds": _thresholds(self.thresholds),
            "explanation": explain(contrib, ext.vector, ext.raw),
            "model_version": self.meta.version,
            "quality_gate_passed": self.meta.quality_gate_passed,
        }
        if self.family is not None:
            out["family"] = self._family(verdict, x)
        out["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return out

    def status(self) -> dict[str, Any]:
        family = self.family.status() if self.family else {"loaded": False, "reason": self.family_error}
        return {**_status(self.meta), "family": family}


class UrlModel:
    """The URL model's bundle: scores a URL from its address and its page."""

    def __init__(self, bundle_dir: Path):
        import lightgbm as lgb

        self.dir = bundle_dir
        self.meta: BundleMeta = read_meta(bundle_dir, URL_FEATURES)
        self.calibrate = read_calibration(bundle_dir)
        self.booster = lgb.Booster(model_file=str(bundle_dir / MODEL_FILE))
        self.thresholds = self.meta.thresholds

    def score(self, url: str, final_url: str | None, redirects: list[str], html: str | None) -> dict[str, Any]:
        started = time.perf_counter()
        ext = extract_url(url, final_url, redirects, html)
        x = ext.vector.reshape(1, -1)
        raw = float(self.booster.predict(x)[0])
        contrib = self.booster.predict(x, pred_contrib=True)[0]
        prob = float(self.calibrate(raw))
        return {
            "verdict": _verdict(raw, self.thresholds),
            "probability": round(prob, 6),
            "raw_score": round(raw, 6),
            "thresholds": _thresholds(self.thresholds),
            "explanation": explain(contrib, ext.vector, ext.raw, features=URL_FEATURES),
            "page_used": ext.page_used,
            "model_version": self.meta.version,
            "quality_gate_passed": self.meta.quality_gate_passed,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        }

    def status(self) -> dict[str, Any]:
        return _status(self.meta)


def load_model(bundle_dir: Path, cls=PeModel):
    if not (bundle_dir / MODEL_FILE).exists():
        return None, f"no model bundle in {bundle_dir}"
    try:
        return cls(bundle_dir), None
    except Exception as e:  # a bad bundle must not take the service down
        log.exception("failed to load model bundle")
        return None, f"model bundle in {bundle_dir} is unusable: {e}"


def _url_request(data: bytes) -> tuple[dict | None, str | None]:
    """The URL request's fields, or what is wrong with it."""
    try:
        body = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        return None, "body is not JSON"
    if not isinstance(body, dict):
        return None, "body must be a JSON object"
    url = body.get("url")
    if not isinstance(url, str) or not url.strip():
        return None, "url is required"
    final_url = body.get("final_url")
    if final_url is not None and not isinstance(final_url, str):
        return None, "final_url must be a string or null"
    redirects = body.get("redirects") or []
    if not isinstance(redirects, list) or not all(isinstance(r, str) for r in redirects):
        return None, "redirects must be a list of strings"
    html = body.get("html")
    if html is not None and not isinstance(html, str):
        return None, "html must be a string or null"
    return {"url": url, "final_url": final_url, "redirects": redirects[:MAX_REDIRECTS], "html": html}, None


class Handler(BaseHTTPRequestHandler):
    server_version = f"verdyx-ml/{__version__}"
    protocol_version = "HTTP/1.1"

    # Set on the class by `make_server`.
    model: PeModel | None = None
    load_error: str | None = None
    url_model: UrlModel | None = None
    url_load_error: str | None = "URL model not configured"
    max_bytes: int = 64 * 1024 * 1024
    token: str | None = None
    slots: threading.BoundedSemaphore = threading.BoundedSemaphore(2)

    def log_message(self, fmt: str, *args) -> None:
        log.info("%s %s", self.address_string(), fmt % args)

    def _send(self, status: HTTPStatus, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self) -> bool:
        if not self.token:
            return True
        given = self.headers.get("X-Verdyx-ML-Token", "")
        return hmac.compare_digest(given.encode(), self.token.encode())

    def do_GET(self) -> None:
        if self.path != "/health":
            return self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
        body: dict[str, Any] = {"status": "ok", "service": "verdyx-ml", "version": __version__}
        for key, model, error in (("pe_model", self.model, self.load_error), ("url_model", self.url_model, self.url_load_error)):
            if model is not None:
                body[key] = {"loaded": True, **model.status()}
            else:
                body[key] = {"loaded": False, "reason": error}
        self._send(HTTPStatus.OK, body)

    def _read_body(self, limit: int, what: str, drain_up_to: int = 0) -> bytes | None:
        """The request body, or None after an error response was sent.

        A body over the limit is not read, so the caller may see the
        connection close before the 413. Up to `drain_up_to` bytes are read
        and dropped first, so a slightly oversized request gets a clean 413."""
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send(HTTPStatus.LENGTH_REQUIRED, {"error": "Content-Length required"})
            return None
        if length <= 0:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "empty body"})
            return None
        if length > limit:
            if length <= drain_up_to:
                self.rfile.read(length)
            # Otherwise drain nothing: closing is cheaper than reading a huge body.
            self.close_connection = True
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": f"{what} larger than {limit} bytes"})
            return None
        data = self.rfile.read(length)
        if len(data) != length:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "body shorter than Content-Length"})
            return None
        return data

    def _run(self, score, what: str) -> None:
        """Score within the shared concurrency limit."""
        if not self.slots.acquire(timeout=30):
            return self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "busy, try again"})
        try:
            result = score()
        except Exception as e:
            log.exception("scoring failed")
            return self._send(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": f"could not score {what}: {type(e).__name__}"})
        finally:
            self.slots.release()
        self._send(HTTPStatus.OK, result)

    def do_POST(self) -> None:
        if self.path not in ("/v1/pe/score", "/v1/url/score", "/v1/pe/features"):
            return self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
        if not self._authorized():
            return self._send(HTTPStatus.UNAUTHORIZED, {"error": "missing or wrong service token"})
        if self.path == "/v1/url/score":
            return self._score_url()
        if self.path == "/v1/pe/features":
            return self._pe_features()
        data = self._read_body(self.max_bytes, "file")
        if data is None:
            return None
        if self.model is None:
            return self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": self.load_error or "model not loaded"})
        model = self.model
        self._run(lambda: model.score(data), "file")

    def _pe_features(self) -> None:
        data = self._read_body(self.max_bytes, "file")
        if data is None:
            return None
        if not self.slots.acquire(timeout=30):
            return self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "busy, try again"})
        try:
            ext = extract(data)
        except Exception as e:
            log.exception("feature extraction failed")
            return self._send(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": f"could not read the file: {type(e).__name__}", "reason": "unreadable"})
        finally:
            self.slots.release()
        if not ext.is_pe:
            return self._send(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "not a Windows PE file", "reason": "not_pe"})
        vector = [None if not math.isfinite(v) else float(v) for v in ext.vector.tolist()]
        self._send(HTTPStatus.OK, {"featureset": featureset_id(PE_FEATURES), "dim": len(vector), "vector": vector})

    def _score_url(self) -> None:
        data = self._read_body(URL_MAX_BYTES, "request", drain_up_to=2 * URL_MAX_BYTES)
        if data is None:
            return None
        req, why = _url_request(data)
        if req is None:
            return self._send(HTTPStatus.BAD_REQUEST, {"error": why})
        if self.url_model is None:
            return self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": self.url_load_error or "URL model not loaded"})
        model = self.url_model
        self._run(lambda: model.score(**req), "URL")


def make_server(
    host: str,
    port: int,
    bundle_dir: Path,
    max_bytes: int = 64 * 1024 * 1024,
    max_concurrent: int = 2,
    token: str | None = None,
    url_bundle_dir: Path | None = None,
) -> ThreadingHTTPServer:
    model, error = load_model(bundle_dir)
    url_model, url_error = (None, "URL model not configured")
    if url_bundle_dir is not None:
        url_model, url_error = load_model(url_bundle_dir, UrlModel)
    for name, m, err in (("PE", model, error), ("URL", url_model, url_error)):
        if m is not None:
            log.info("loaded %s model %s (quality gate %s)", name, m.meta.version,
                     "passed" if m.meta.quality_gate_passed else "FAILED")
            # Warm up so the first real request isn't slow.
            m.booster.predict(np.zeros((1, m.booster.num_feature()), dtype=np.float32))
            if getattr(m, "family", None) is not None:
                m.family.booster.predict(np.zeros((1, m.family.booster.num_feature()), dtype=np.float32))
                log.info("loaded family model %s (quality gate %s)", m.family.version,
                         "passed" if m.family.quality_gate_passed else "FAILED")
        else:
            log.warning("%s model: %s; its endpoint returns 503 until a bundle is installed", name, err)
    handler = type(
        "BoundHandler",
        (Handler,),
        {
            "model": model,
            "load_error": error,
            "url_model": url_model,
            "url_load_error": url_error,
            "max_bytes": max_bytes,
            "token": token or None,
            "slots": threading.BoundedSemaphore(max_concurrent),
        },
    )
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def main() -> None:
    logging.basicConfig(level=os.environ.get("ML_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    server = make_server(
        os.environ.get("ML_HOST", "0.0.0.0"),
        int(os.environ.get("ML_PORT", "8090")),
        Path(os.environ.get("ML_PE_BUNDLE_DIR", "/models/pe")),
        max_bytes=int(os.environ.get("ML_MAX_BYTES", str(64 * 1024 * 1024))),
        max_concurrent=int(os.environ.get("ML_MAX_CONCURRENT", "2")),
        token=os.environ.get("ML_SERVICE_TOKEN"),
        url_bundle_dir=Path(os.environ.get("ML_URL_BUNDLE_DIR", "/models/url")),
    )
    log.info("listening on %s:%s", *server.server_address[:2])
    server.serve_forever()


if __name__ == "__main__":
    main()
