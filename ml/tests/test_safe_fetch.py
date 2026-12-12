"""The collector's fetcher reaches only public addresses and stays within its caps."""

import http.server
import ipaddress
import socket
import threading

import pytest

from verdyx_ml import safe_fetch
from verdyx_ml.safe_fetch import fetch

LOOPBACK = ipaddress.ip_address("127.0.0.1")


def resolver_for(table):
    """A fake getaddrinfo: host -> list of IP strings."""

    def resolve(host, port, *args, **kwargs):
        if host not in table:
            raise socket.gaierror("unknown host")
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in table[host]]

    return resolve


def only_loopback(ip):
    return ip == LOOPBACK


class _Handler(http.server.BaseHTTPRequestHandler):
    routes: dict = {}

    def do_GET(self):  # noqa: N802
        status, headers, body = self.routes.get(self.path, (404, {}, b"missing"))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _Handler.routes = {}
    yield srv.server_address[1], _Handler.routes
    srv.shutdown()


@pytest.fixture
def no_connections(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a connection was attempted")

    monkeypatch.setattr(safe_fetch.socket, "create_connection", refuse)


@pytest.mark.parametrize("ip", ["10.0.0.1", "127.0.0.1", "169.254.169.254", "::1", "192.168.1.1", "100.64.0.1", "0.0.0.0"])
def test_refuses_private_loopback_link_local_and_metadata(ip, no_connections):
    got = fetch("http://inside.example/", resolver=resolver_for({"inside.example": [ip]}))
    assert got.error and got.error.startswith("refused")
    assert got.html is None


def test_refuses_ip_literal_urls_to_private_addresses(no_connections):
    got = fetch("http://169.254.169.254/latest/meta-data/", resolver=resolver_for({"169.254.169.254": ["169.254.169.254"]}))
    assert got.error.startswith("refused")


def test_refuses_when_any_resolved_address_is_private(no_connections):
    got = fetch("http://mixed.example/", resolver=resolver_for({"mixed.example": ["93.184.216.34", "10.0.0.1"]}))
    assert got.error.startswith("refused")


def test_fetches_a_page_from_an_allowed_address(server):
    port, routes = server
    routes["/"] = (200, {"Content-Type": "text/html"}, b"<title>hi</title>")
    got = fetch(f"http://site.example:{port}/", resolver=resolver_for({"site.example": ["127.0.0.1"]}), allow=only_loopback)
    assert got.error is None and got.status == 200 and got.html == b"<title>hi</title>"
    assert got.final_url == f"http://site.example:{port}/" and got.redirects == []


def test_rechecks_every_redirect_hop(server):
    port, routes = server
    routes["/"] = (302, {"Location": f"http://internal.example:{port}/admin"}, b"")
    got = fetch(
        f"http://site.example:{port}/",
        resolver=resolver_for({"site.example": ["127.0.0.1"], "internal.example": ["10.0.0.5"]}),
        allow=only_loopback,
    )
    assert got.error.startswith("refused")
    assert got.redirects == [f"http://site.example:{port}/"]
    assert got.final_url == f"http://internal.example:{port}/admin"


def test_follows_redirects_and_records_the_chain(server):
    port, routes = server
    routes["/a"] = (301, {"Location": "/b"}, b"")
    routes["/b"] = (200, {"Content-Type": "text/html"}, b"ok")
    got = fetch(f"http://site.example:{port}/a", resolver=resolver_for({"site.example": ["127.0.0.1"]}), allow=only_loopback)
    assert got.html == b"ok"
    assert got.redirects == [f"http://site.example:{port}/a"]
    assert got.final_url == f"http://site.example:{port}/b"


def test_caps_body_at_512_kb(server):
    port, routes = server
    routes["/"] = (200, {"Content-Type": "text/html"}, b"x" * 1_000_000)
    got = fetch(f"http://site.example:{port}/", resolver=resolver_for({"site.example": ["127.0.0.1"]}), allow=only_loopback)
    assert len(got.html) == 524_288


def test_stops_after_5_redirects(server):
    port, routes = server
    for i in range(10):
        routes[f"/r{i}"] = (302, {"Location": f"/r{i + 1}"}, b"")
    got = fetch(f"http://site.example:{port}/r0", resolver=resolver_for({"site.example": ["127.0.0.1"]}), allow=only_loopback)
    assert got.error == "too many redirects"
    assert len(got.redirects) == 6


@pytest.mark.parametrize("url", ["ftp://site.example/", "file:///etc/hosts", "javascript:alert(1)", "data:text/html,hi", "", "http://"])
def test_only_http_and_https(url, no_connections):
    got = fetch(url, resolver=resolver_for({}))
    assert got.error and got.error.startswith("refused")


def test_unknown_host_is_an_error_not_an_exception(no_connections):
    got = fetch("http://nowhere.example/", resolver=resolver_for({}))
    assert got.error and got.html is None


def test_non_html_bodies_are_not_kept(server):
    port, routes = server
    routes["/f.zip"] = (200, {"Content-Type": "application/zip"}, b"PK\x03\x04")
    got = fetch(f"http://site.example:{port}/f.zip", resolver=resolver_for({"site.example": ["127.0.0.1"]}), allow=only_loopback)
    assert got.status == 200 and got.html is None and got.error is None


def _drip_server(headers_first: bool):
    """A server that sends one byte every 0.3 s, forever."""
    import time as _time

    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(4)
    stop = threading.Event()

    def serve():
        lsock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
            except OSError:
                continue
            try:
                conn.recv(4096)
                if headers_first:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1000000\r\n\r\n")
                    payload = b"a"
                else:
                    payload = b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 10_000
                for i in range(len(payload) if not headers_first else 10_000):
                    if stop.is_set():
                        break
                    conn.sendall(payload[i : i + 1] if not headers_first else payload)
                    _time.sleep(0.3)
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return lsock.getsockname()[1], stop


@pytest.mark.parametrize("headers_first", [True, False], ids=["slow-body", "slow-headers"])
def test_a_drip_feeding_server_cannot_hold_a_fetch_past_its_deadline(headers_first):
    import time as _time

    port, stop = _drip_server(headers_first)
    try:
        started = _time.monotonic()
        got = fetch(f"http://slow.example:{port}/", timeout=1.5, resolver=resolver_for({"slow.example": ["127.0.0.1"]}), allow=only_loopback)
        took = _time.monotonic() - started
    finally:
        stop.set()
    assert took < 3, f"fetch took {took:.1f}s with a 1.5s deadline"
    assert got.error == "timed out"
    assert got.html is None
