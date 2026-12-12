"""Fetch a page from the public internet, and nothing else.

The collector fetches links from phishing feeds, which anyone can submit to.
A link to `http://169.254.169.254/` or to a name that resolves to the
worker's private network must not be fetched. So for every hop:

1. Only `http` and `https`.
2. The host is resolved, and every address it resolves to must be public
   (`ipaddress.ip_address(..).is_global`). One private address refuses it.
3. The connection goes to the address that was checked, with the host name
   in the `Host` header and TLS SNI, so a second DNS answer can't swap it.

The page is read with no JavaScript, no cookies, a 512 KB cap, a 10 s
deadline for the whole fetch and at most 5 redirects. Certificates are not
checked: phishing sites often have bad ones, and the page is only read.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlsplit

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
_REDIRECTS = {301, 302, 303, 307, 308}
_CHUNK = 65_536


@dataclass
class Fetched:
    final_url: str
    redirects: list[str]  # every URL that answered with a redirect, in order
    status: int  # HTTP status of the last response; 0 if there was none
    html: bytes | None  # the body, when it is HTML or text
    error: str | None


def _is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_global


def _tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _HTTP(http.client.HTTPConnection):
    def __init__(self, ip: str, host: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _HTTPS(http.client.HTTPSConnection):
    def __init__(self, ip: str, host: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout, context=_tls_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _resolve(host: str, port: int, resolver, allow) -> tuple[str | None, str | None]:
    """The address to connect to, or why not."""
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as e:
        return None, f"cannot resolve {host}: {e}"
    ips = []
    for info in infos:
        try:
            ips.append(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
        except ValueError:
            return None, f"refused: {host} resolved to an unreadable address"
    if not ips:
        return None, f"cannot resolve {host}"
    for ip in ips:
        if not allow(ip):
            return None, f"refused: {host} resolves to a non-public address"
    return str(ips[0]), None


def fetch(
    url: str,
    timeout: float = 10,
    max_bytes: int = 524_288,
    max_redirects: int = 5,
    resolver=socket.getaddrinfo,
    allow: Callable[[ipaddress.IPv4Address | ipaddress.IPv6Address], bool] = _is_public,
) -> Fetched:
    deadline = time.monotonic() + timeout
    redirects: list[str] = []
    current = (url or "").strip()
    while True:
        try:
            parts = urlsplit(current)
            host = parts.hostname
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            return Fetched(current, redirects, 0, None, "refused: unreadable URL")
        if parts.scheme not in ("http", "https") or not host:
            return Fetched(current, redirects, 0, None, f"refused: only http and https ({parts.scheme or 'none'})")
        ip, why = _resolve(host, port, resolver, allow)
        if ip is None:
            return Fetched(current, redirects, 0, None, why)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return Fetched(current, redirects, 0, None, "timed out")
        conn_cls = _HTTPS if parts.scheme == "https" else _HTTP
        conn = conn_cls(ip, host, port, timeout=remaining)
        # The socket timeout bounds each read, not the whole fetch: a server
        # sending one byte at a time would never trip it. At the deadline the
        # socket is shut down, which ends any read in progress.
        expired = threading.Event()

        def _expire(conn=conn):
            expired.set()
            sock = conn.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        watchdog = threading.Timer(remaining, _expire)
        watchdog.daemon = True
        watchdog.start()
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        try:
            conn.request(
                "GET", path,
                headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8", "Accept-Encoding": "identity"},
            )  # fmt: skip
            resp = conn.getresponse()
            status = resp.status
            if status in _REDIRECTS and resp.getheader("Location"):
                location = resp.getheader("Location")
                redirects.append(current)
                current = urljoin(current, location.strip())
                conn.close()
                if len(redirects) > max_redirects:
                    return Fetched(current, redirects, status, None, "too many redirects")
                continue
            ctype = (resp.getheader("Content-Type") or "").lower()
            body = None
            if not ctype or "html" in ctype or ctype.startswith("text/"):
                chunks, size = [], 0
                while size < max_bytes:
                    if expired.is_set() or time.monotonic() > deadline:
                        return Fetched(current, redirects, status, None, "timed out")
                    chunk = resp.read(min(_CHUNK, max_bytes - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                if expired.is_set():
                    return Fetched(current, redirects, status, None, "timed out")
                body = b"".join(chunks)
            return Fetched(current, redirects, status, body, None)
        except (OSError, http.client.HTTPException, ValueError) as e:
            if expired.is_set():
                return Fetched(current, redirects, 0, None, "timed out")
            return Fetched(current, redirects, 0, None, f"{type(e).__name__}: {e}"[:200])
        finally:
            watchdog.cancel()
            conn.close()
