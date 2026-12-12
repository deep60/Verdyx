"""POST /v1/url/score: scoring a URL and its page over HTTP."""

import json
import threading
import urllib.error
import urllib.request

import pytest

from conftest import build_pe
from url_fixtures import phish_page
from verdyx_ml.server import make_server

KEY_HEADER = "X-Verdyx-ML-Token"


@pytest.fixture()
def serve(trained_bundle, url_bundle):
    servers = []

    def start(bundle_dir=trained_bundle, url_bundle_dir=url_bundle, **kw):
        srv = make_server("127.0.0.1", 0, bundle_dir, url_bundle_dir=url_bundle_dir, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()


def _post(base, path, data: bytes, headers=None):
    req = urllib.request.Request(base + path, data=data, method="POST", headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _score(base, body: dict, headers=None):
    return _post(base, "/v1/url/score", json.dumps(body).encode(), headers)


def _health(base):
    with urllib.request.urlopen(base + "/health") as r:
        return json.loads(r.read())


def test_scores_a_phish_page_with_reasons(serve):
    base = serve()
    status, body = _score(base, {
        "url": "https://paypal-verify-1a2b.top/signin/paypal.html", "final_url": None,
        "redirects": [], "html": phish_page("paypal"),
    })  # fmt: skip
    assert status == 200, body
    assert body["verdict"] == "malicious"
    assert body["page_used"] is True
    assert 0.0 <= body["probability"] <= 1.0
    assert body["model_version"] == "url-test" and body["quality_gate_passed"] is True
    assert body["explanation"]["summary"].startswith("Main reasons")
    assert body["explanation"]["reasons"]
    assert set(body["thresholds"]) >= {"malicious", "suspicious"}


def test_scores_without_a_page(serve):
    status, body = _score(serve(), {"url": "https://garden1234.org/"})
    assert status == 200 and body["page_used"] is False


def test_url_endpoint_503_without_bundle_while_pe_still_works(serve, tmp_path):
    base = serve(url_bundle_dir=tmp_path / "none")
    status, body = _score(base, {"url": "https://a.org/"})
    assert status == 503 and "no model bundle" in body["error"]
    status, body = _post(base, "/v1/pe/score", build_pe(), {"Content-Type": "application/octet-stream"})
    assert status == 200 and body["applicable"] is True


def test_a_pe_bundle_is_refused_as_the_url_model(serve, trained_bundle):
    base = serve(url_bundle_dir=trained_bundle)
    status, body = _score(base, {"url": "https://a.org/"})
    assert status == 503 and "feature set" in body["error"]


@pytest.mark.parametrize(
    "data, code",
    [
        (b"{not json", 400),
        (b"[]", 400),
        (json.dumps({"html": "<p>"}).encode(), 400),
        (json.dumps({"url": 5}).encode(), 400),
        (json.dumps({"url": "https://a.org/", "redirects": "x"}).encode(), 400),
        (json.dumps({"url": "https://a.org/", "html": 7}).encode(), 400),
    ],
)
def test_rejects_malformed_bodies(serve, data, code):
    status, body = _post(serve(), "/v1/url/score", data)
    assert status == code and body["error"]


def test_rejects_oversized_bodies(serve):
    status, body = _score(serve(), {"url": "https://a.org/", "html": "x" * 4_000_000})
    assert status == 413


def test_html_beyond_512_kb_within_the_body_limit_is_scored(serve):
    status, body = _score(serve(), {"url": "https://a.org/", "html": "x" * 560_000})
    assert status == 200 and body["page_used"] is True


def test_health_reports_both_models(serve, tmp_path):
    h = _health(serve())
    assert h["pe_model"]["loaded"] is True
    assert h["url_model"]["loaded"] is True and h["url_model"]["model_version"] == "url-test"
    h = _health(serve(url_bundle_dir=tmp_path / "none"))
    assert h["pe_model"]["loaded"] is True
    assert h["url_model"]["loaded"] is False and h["url_model"]["reason"]


def test_key_header_is_required_when_set(serve):
    base = serve(token="s3")
    status, _ = _score(base, {"url": "https://a.org/"})
    assert status == 401
    status, _ = _score(base, {"url": "https://a.org/"}, {KEY_HEADER: "s3"})
    assert status == 200


@pytest.mark.parametrize("char", ['"', "\\", "\n", "\x00"], ids=["quotes", "backslashes", "newlines", "nul"])
def test_a_512_kb_page_is_scored_however_much_json_escaping_it_needs(serve, char):
    html = phish_page("paypal") + char * (512 * 1024 - len(phish_page("paypal")))
    redirects = [f"https://hop{i}.example/" + "p" * 2000 for i in range(20)]
    status, body = _score(serve(), {"url": "https://a.org/" + "q" * 8000, "final_url": "https://b.org/", "redirects": redirects, "html": html})
    assert status == 200, body
    assert body["page_used"] is True
