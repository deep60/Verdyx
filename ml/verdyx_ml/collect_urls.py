"""Collect dated phishing and benign pages for the URL model, on the worker.

Every hour it:

1. Polls public phishing feeds that Verdyx does not vote with (OpenPhish's
   community feed and Phishing.Database), and fetches each new link once,
   within the hour it was first seen.
2. Fetches its share of the day's benign pages: half real sign-in pages of
   brands (`data/login_pages.txt`, round-robin), half random sites from the
   Tranco top 100,000, each with its home page and one deeper page.
3. Deletes the oldest daily shard while the data is over its disk cap.

Records go to `<data_dir>/<YYYY-MM-DD>.jsonl.gz`, one JSON object per line
(see `url_dataset.UrlRecord`). A link that now redirects to a well-known site
(kits often send visitors to the real brand once reported) is kept, labelled
phishing, but without the page: the real brand's page is not phishing.

If the abuse.ch and Google Safe Browsing keys are set, each phishing link is
also looked up in URLhaus and Safe Browsing at fetch time. That only marks
whether the feeds Verdyx uses had it ("missed by feeds") for the training
report. It is never a feature.

Run: `python -m verdyx_ml.collect_urls`. Settings come from the environment:
`URL_DATA_DIR` (default /data), `URL_COLLECT_BENIGN_PER_DAY` (500),
`URL_COLLECT_MAX_GB` (10), `ABUSE_CH_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`.
"""

from __future__ import annotations

import base64
import csv
import gzip
import io
import json
import os
import random
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlsplit

from .safe_fetch import Fetched, fetch
from .url_features import DATA_DIR, is_brand_or_popular, registered_domain

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_TOP = 100_000
TRANCO_MAX_AGE = 7 * 86_400
FEED_MAX_BYTES = 20 * 2**20
MAX_NEW_PER_POLL = 2_000
WORKERS = 8
URLHAUS_URL_API = "https://urlhaus-api.abuse.ch/v1/url/"
SAFE_BROWSING_API = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def _log(msg: str) -> None:
    print(f"[collect_urls {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S}] {msg}", file=sys.stderr, flush=True)


# ── Feeds ─────────────────────────────────────────────────────────────────────


def parse_lines(text: str) -> list[str]:
    """One URL per line; blank lines and `#` comments are skipped."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and line.lower().startswith(("http://", "https://")):
            out.append(line)
    return out


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    parse: Callable[[str], list[str]]


# Checked 2026-12-11. openphish.com/feed.txt redirects to this GitHub copy.
OPENPHISH = Feed("openphish", "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt", parse_lines)
# The project's own download host. Its GitHub repo splits each list into numbered
# files, so the old raw link is a 404 (checked 2026-12-24). The list is short,
# a few links a day, and is empty until the day's first one.
PHISHING_DATABASE = Feed(
    "phishing_database",
    "https://phish.co.za/latest/phishing-links-NEW-today.txt",
    parse_lines,
)
FEEDS = [OPENPHISH, PHISHING_DATABASE]


def _http_get(url: str, max_bytes: int = FEED_MAX_BYTES, timeout: float = 60) -> bytes:
    """GET from a fixed, trusted source (a feed or Tranco), size-capped."""
    req = urllib.request.Request(url, headers={"User-Agent": "verdyx-url-collector"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 — fixed https URLs
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{url} is larger than {max_bytes} bytes")
    return data


def _read_feed(url: str) -> str:
    return _http_get(url).decode("utf-8", errors="replace")


def _post_json(url: str, data: bytes, headers: dict) -> dict:
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 — fixed https URLs
        return json.loads(resp.read(1_000_000) or b"{}")


class FeedLookups:
    """Whether the feeds Verdyx votes with had a link when it was collected."""

    def __init__(self, abuse_ch_api_key: str | None, safe_browsing_api_key: str | None, post=_post_json):
        self.abuse_ch = abuse_ch_api_key or None
        self.safe_browsing = safe_browsing_api_key or None
        self._post = post

    def missed(self, url: str) -> bool | None:
        """True when every configured lookup found nothing, False when any
        listed it, None with no keys or when a lookup failed."""
        if not self.abuse_ch and not self.safe_browsing:
            return None
        try:
            if self.abuse_ch:
                body = urllib.parse.urlencode({"url": url}).encode()
                r = self._post(URLHAUS_URL_API, body, {"Auth-Key": self.abuse_ch, "Content-Type": "application/x-www-form-urlencoded"})
                status = r.get("query_status")
                if status == "ok":
                    return False
                if status not in ("no_results", "no_result"):
                    return None
            if self.safe_browsing:
                body = json.dumps({
                    "client": {"clientId": "verdyx-url-collector", "clientVersion": "1"},
                    "threatInfo": {
                        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url}],
                    },
                }).encode()  # fmt: skip
                r = self._post(SAFE_BROWSING_API, body, {"X-Goog-Api-Key": self.safe_browsing, "Content-Type": "application/json"})
                if r.get("matches"):
                    return False
            return True
        except Exception:  # noqa: BLE001 — a lookup failing must not stop collection
            return None


# ── Benign sources ────────────────────────────────────────────────────────────


def load_login_pages(path: Path = DATA_DIR / "login_pages.txt") -> list[str]:
    return [l.strip() for l in path.read_text().splitlines() if l.strip() and not l.startswith("#")]


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for k, v in attrs:
                if k == "href" and v:
                    self.hrefs.append(v)


def same_site_link(page_url: str, html: bytes | None, rng: random.Random) -> str | None:
    """A random link on the page to another page of the same site."""
    if not html:
        return None
    p = _Links()
    try:
        p.feed(html.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        pass
    base_host = urlsplit(page_url).hostname or ""
    site = registered_domain(base_host)
    seen, out = set(), []
    for href in p.hrefs:
        try:
            u = urljoin(page_url, href.strip()).split("#", 1)[0]
            parts = urlsplit(u)
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and parts.hostname and registered_domain(parts.hostname) == site:
            if u.rstrip("/") != page_url.rstrip("/") and u not in seen:
                seen.add(u)
                out.append(u)
    return rng.choice(out) if out else None


# ── The collector ─────────────────────────────────────────────────────────────


class Collector:
    def __init__(
        self,
        data_dir: Path,
        feeds: list[Feed],
        benign_per_day: int = 500,
        max_bytes_on_disk: int = 10 * 2**30,
        lookups: FeedLookups | None = None,
        now: Callable[[], float] = time.time,
        fetcher: Callable[..., Fetched] = fetch,
        feed_reader: Callable[[str], str] = _read_feed,
        tranco_loader: Callable[[], list[str]] | None = None,
        login_pages: list[str] | None = None,
        seed: int | None = None,
    ):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.feeds = feeds
        self.benign_per_day = benign_per_day
        self.max_bytes_on_disk = max_bytes_on_disk
        self.lookups = lookups
        self.now = now
        self.fetcher = fetcher
        self.feed_reader = feed_reader
        self.tranco_loader = tranco_loader or self._tranco
        self.login_pages = login_pages if login_pages is not None else load_login_pages()
        self.rng = random.Random(seed)
        self.seen = self._load_seen()

    # ── state ──

    @property
    def _seen_path(self) -> Path:
        return self.data_dir / "seen.txt.gz"

    def _load_seen(self) -> set[str]:
        seen: set[str] = set()
        try:
            with gzip.open(self._seen_path, "rt", encoding="utf-8") as f:
                for line in f:
                    seen.add(line.rstrip("\n"))
        except FileNotFoundError:
            pass
        except (OSError, EOFError):  # a torn last write: keep what was read
            pass
        return seen

    def _remember(self, urls: list[str]) -> None:
        if urls:
            with gzip.open(self._seen_path, "at", encoding="utf-8") as f:
                f.write("".join(u + "\n" for u in urls))

    def _login_cursor(self) -> int:
        try:
            return int((self.data_dir / "login_cursor.txt").read_text().strip())
        except (OSError, ValueError):
            return 0

    def _set_login_cursor(self, value: int) -> None:
        (self.data_dir / "login_cursor.txt").write_text(f"{value}\n")

    def _tranco(self) -> list[str]:
        """The Tranco top 100,000, downloaded again when a week old."""
        path = self.data_dir / "tranco.csv"
        fresh = path.exists() and self.now() - path.stat().st_mtime < TRANCO_MAX_AGE
        if not fresh:
            try:
                data = _http_get(TRANCO_URL, max_bytes=50 * 2**20, timeout=120)
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    name = next(n for n in z.namelist() if n.endswith(".csv"))
                    rows = z.read(name).decode("utf-8", errors="replace").splitlines()[:TRANCO_TOP]
                path.write_text("\n".join(rows) + "\n")
            except Exception as e:  # noqa: BLE001
                _log(f"could not refresh the Tranco list: {e}")
        if not path.exists():
            return []
        return [row[1] for row in csv.reader(path.read_text().splitlines()) if len(row) >= 2]

    # ── writing ──

    def _shard(self, ts: float) -> Path:
        return self.data_dir / f"{datetime.fromtimestamp(ts, timezone.utc):%Y-%m-%d}.jsonl.gz"

    def _write(self, records: list[dict]) -> None:
        if not records:
            return
        with gzip.open(self._shard(self.now()), "at", encoding="utf-8") as f:
            f.write("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records))

    def _record(self, url: str, got: Fetched, label: int, source: str, status: str, keep_page: bool, **extra) -> dict:
        html = got.html if keep_page and status == "ok" else None
        return {
            "url": url,
            "final_url": got.final_url,
            "redirects": got.redirects,
            "html_gz_b64": base64.b64encode(gzip.compress(html)).decode() if html else None,
            "first_seen": int(self.now()),
            "fetched_at": int(self.now()),
            "label": label,
            "source": source,
            "status": status,
            "http_status": got.status,
            "error": got.error,
            **extra,
        }

    @staticmethod
    def _status(got: Fetched) -> str:
        if got.error or got.status == 0 or got.status >= 400 or not got.html:
            return "down"
        return "ok"

    # ── work ──

    def _fetch_all(self, urls: list[str]) -> list[Fetched]:
        if len(urls) <= 1:
            return [self.fetcher(u) for u in urls]
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            return list(pool.map(self.fetcher, urls))

    def poll_feeds(self) -> int:
        """Fetch every link the feeds list that hasn't been seen. Returns how
        many were stored."""
        stored = 0
        for feed in self.feeds:
            try:
                links = feed.parse(self.feed_reader(feed.url))
            except Exception as e:  # noqa: BLE001 — one feed failing skips that feed
                _log(f"{feed.name}: could not read the feed: {e}")
                continue
            new = []
            for link in links:
                if link not in self.seen and link not in new:
                    new.append(link)
            new = new[:MAX_NEW_PER_POLL]
            records = []
            for link, got in zip(new, self._fetch_all(new)):
                status = self._status(got)
                final_host = (urlsplit(got.final_url).hostname or "") if got.final_url else ""
                if status == "ok" and got.redirects and is_brand_or_popular(final_host):
                    status = "redirected_away"
                missed = self.lookups.missed(link) if self.lookups else None
                records.append(
                    self._record(link, got, 1, feed.name, status, keep_page=True, missed_by_feeds=missed, reference_login=False)
                )
            self._write(records)
            self._remember(new)
            self.seen.update(new)
            stored += len(records)
            if new:
                _log(f"{feed.name}: stored {len(records)} new links")
        return stored

    def sample_benign(self, n: int) -> int:
        """Store about `n` benign pages: half real sign-in pages, half from
        Tranco sites (a home page and one deeper page each)."""
        n_login = n // 2
        records = []
        if self.login_pages and n_login:
            start = self._login_cursor()
            urls = [self.login_pages[(start + i) % len(self.login_pages)] for i in range(n_login)]
            for url, got in zip(urls, self._fetch_all(urls)):
                records.append(self._record(url, got, 0, "login_pages", self._status(got), True, missed_by_feeds=None, reference_login=True))
            self._set_login_cursor((start + n_login) % len(self.login_pages))
        want = n - n_login
        sites = self.tranco_loader()
        tranco: list[dict] = []
        tries = 0
        while sites and len(tranco) < want and tries < want * 3:
            batch = [f"https://{self.rng.choice(sites)}/" for _ in range(max(1, min(WORKERS, (want - len(tranco) + 1) // 2)))]
            tries += len(batch)
            for url, got in zip(batch, self._fetch_all(batch)):
                if len(tranco) >= want:
                    break
                tranco.append(self._record(url, got, 0, "tranco", self._status(got), True, missed_by_feeds=None, reference_login=False))
                deeper = same_site_link(got.final_url, got.html, self.rng) if self._status(got) == "ok" else None
                if deeper and len(tranco) < want:
                    g2 = self.fetcher(deeper)
                    tranco.append(self._record(deeper, g2, 0, "tranco", self._status(g2), True, missed_by_feeds=None, reference_login=False))
        records += tranco
        self._write(records)
        return len(records)

    def enforce_disk_cap(self) -> list[Path]:
        """Delete the oldest daily shards while the data is over its cap."""
        shards = sorted(self.data_dir.glob("*.jsonl.gz"))
        total = sum(p.stat().st_size for p in shards) + sum(
            p.stat().st_size for p in (self._seen_path, self.data_dir / "tranco.csv") if p.exists()
        )
        deleted = []
        while total > self.max_bytes_on_disk and len(shards) > 1:
            oldest = shards.pop(0)
            total -= oldest.stat().st_size
            oldest.unlink()
            deleted.append(oldest)
            _log(f"over the disk cap: deleted {oldest.name}")
        return deleted


def main(argv: list[str] | None = None) -> int:
    data_dir = Path(os.environ.get("URL_DATA_DIR", "/data"))
    per_day = int(os.environ.get("URL_COLLECT_BENIGN_PER_DAY", "500"))
    max_gb = float(os.environ.get("URL_COLLECT_MAX_GB", "10"))
    lookups = FeedLookups(os.environ.get("ABUSE_CH_API_KEY"), os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY"))
    c = Collector(data_dir, FEEDS, benign_per_day=per_day, max_bytes_on_disk=int(max_gb * 2**30), lookups=lookups)
    _log(
        f"collecting into {data_dir}: {per_day} benign pages a day, cap {max_gb:g} GB, "
        f"feed lookups {'on' if lookups.abuse_ch or lookups.safe_browsing else 'off'}"
    )
    owed = 0.0
    while True:
        started = time.time()
        try:
            c.poll_feeds()
            owed += per_day / 24
            n = int(owed)
            if n:
                c.sample_benign(n)
                owed -= n
            c.enforce_disk_cap()
        except Exception as e:  # noqa: BLE001 — keep collecting next hour
            _log(f"this hour failed: {type(e).__name__}: {e}")
        time.sleep(max(60.0, 3600 - (time.time() - started)))


if __name__ == "__main__":
    raise SystemExit(main())
