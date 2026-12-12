"""Reading URL data and splitting it so the test score is honest.

Two sources:

- **Collector shards** (`*.jsonl.gz`), written on the worker by
  `collect_urls.py`: one JSON object per line, dated by when the link was
  first seen.
- **The Phishpedia bootstrap**: older labelled pages that only ever train.

Phishing kits are uploaded hundreds of times, to many domains, with the same
page. If copies of one kit land in both training and test, the test measures
memory, not detection. So every record belongs to two groups, its registered
domain and a hash of its whitespace-normalised page, and no group crosses a
split.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator
from urllib.parse import urlsplit

import numpy as np

from .url_features import FEATURE_DIM, blank_page, extract, registered_domain

PHISH_DIR = "phish_sample_30k"
BENIGN_DIR = "benign_sample_30k"
_URL = re.compile(r"https?://[^\s'\"<>{}]+")
_SPACE = re.compile(r"\s+")
# What differs between copies of one kit: links (often to the victim's own
# domain), attribute values (tokens, IDs), comments (build stamps), numbers
# and hex runs.
_KIT_NOISE = [
    re.compile(r"<!--.*?-->", re.S),
    re.compile(r"https?://[^\s'\"<>]*"),
    re.compile(r"=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)"),
    re.compile(r"\b[0-9a-f]{8,}\b"),
    re.compile(r"\d+"),
]


@dataclass
class UrlRecord:
    url: str
    final_url: str | None
    redirects: list[str]
    html: str | None
    first_seen: int
    label: int
    source: str
    status: str  # "ok" | "down" | "redirected_away"
    missed_by_feeds: bool | None
    reference_login: bool = False

    @property
    def route(self) -> tuple[str, str | None, list[str]]:
        """(url, final_url, redirects) as the model sees them. A link that
        now redirects to a real brand's site ends at its last hop before the
        brand, so the brand's own address is never labelled phishing."""
        if self.status != "redirected_away" or not self.redirects:
            return self.url, self.final_url, self.redirects
        last = self.redirects[-1]
        return self.url, (last if last != self.url else None), self.redirects[:-1]

    @property
    def domain(self) -> str:
        _, final, _ = self.route
        try:
            host = urlsplit(final or self.url).hostname or ""
        except ValueError:
            host = ""
        return registered_domain(host) or (final or self.url)

    @property
    def page_hash(self) -> str | None:
        if self.html is None or self.status != "ok":
            return None
        norm = self.html.lower()
        for pat in _KIT_NOISE:
            norm = pat.sub("", norm)
        norm = _SPACE.sub(" ", norm).strip()
        return hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()


# ── Reading ───────────────────────────────────────────────────────────────────


def _record(obj: dict) -> UrlRecord:
    html = None
    if obj.get("html_gz_b64"):
        html = gzip.decompress(base64.b64decode(obj["html_gz_b64"])).decode("utf-8", errors="replace")
    return UrlRecord(
        url=str(obj["url"]),
        final_url=obj.get("final_url"),
        redirects=list(obj.get("redirects") or []),
        html=html,
        first_seen=int(obj["first_seen"]),
        label=int(obj["label"]),
        source=str(obj.get("source", "")),
        status=str(obj.get("status", "ok")),
        missed_by_feeds=obj.get("missed_by_feeds"),
        reference_login=bool(obj.get("reference_login", False)),
    )


def read_shards(data_dir: Path) -> Iterator[UrlRecord]:
    """Every complete record in the collector's shards, oldest shard first.

    A shard the collector was writing when it stopped may end mid-line or
    mid-gzip-block; the complete records before that are kept.
    """
    for path in sorted(Path(data_dir).glob("*.jsonl.gz")):
        try:
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        yield _record(json.loads(line))
                    except (ValueError, KeyError, TypeError, OSError, EOFError, zlib.error):
                        continue
        except (OSError, EOFError, zlib.error):
            continue


def read_bootstrap(root: Path, stats: dict | None = None) -> Iterator[UrlRecord]:
    """The Phishpedia sets: `root/phish_sample_30k/<site>/{info.txt,html.txt}`
    (label 1) and `root/benign_sample_30k/<site>/...` (label 0).

    `info.txt` holds the page's URL, as plain text or inside a dict; the first
    http(s) URL in it is used. A folder whose `info.txt` has no URL is skipped
    and counted in `stats["skipped"]`.
    """
    stats = stats if stats is not None else {}
    stats.setdefault("skipped", 0)
    for label, sub in ((1, PHISH_DIR), (0, BENIGN_DIR)):
        base = Path(root) / sub
        if not base.is_dir():
            continue
        for folder in sorted(p for p in base.iterdir() if p.is_dir()):
            try:
                info = (folder / "info.txt").read_bytes().decode("utf-8", errors="replace")
            except OSError:
                stats["skipped"] += 1
                continue
            m = _URL.search(info)
            if not m:
                stats["skipped"] += 1
                continue
            html_path = folder / "html.txt"
            try:
                html = html_path.read_bytes().decode("utf-8", errors="replace") if html_path.is_file() else None
            except OSError:
                html = None
            yield UrlRecord(
                url=m.group(0).rstrip(".,;"), final_url=None, redirects=[], html=html,
                first_seen=0, label=label, source="bootstrap", status="ok",
                missed_by_feeds=None, reference_login=False,
            )  # fmt: skip


def dedupe(records: Iterable[UrlRecord]) -> list[UrlRecord]:
    """The first record per (registered domain, normalised page hash)."""
    seen: set[tuple[str, str | None]] = set()
    out = []
    for r in records:
        key = (r.domain, r.page_hash)
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


# ── Splitting ─────────────────────────────────────────────────────────────────


def _login_part(domain: str) -> int:
    """Where a real login site goes for good: half test, a quarter calib
    (so thresholds are set with the hardest benign pages in view), a quarter
    train. Index into (train, valid, calib, test)."""
    return (3, 2, 3, 0)[int(hashlib.sha256(domain.encode()).hexdigest()[:8], 16) % 4]


def _newest_per_url(logins: list[UrlRecord]) -> list[UrlRecord]:
    """The real login pages are fetched again every day or so; each counts
    once, by its newest fetch."""
    newest: dict[str, UrlRecord] = {}
    for r in logins:
        if r.url not in newest or r.first_seen > newest[r.url].first_seen:
            newest[r.url] = r
    return list(newest.values())


def time_group_split(
    records: Iterable[UrlRecord],
    valid_frac: float = 0.15,
    calib_frac: float = 0.15,
    test_frac: float = 0.4,
) -> tuple[list[UrlRecord], list[UrlRecord], list[UrlRecord], list[UrlRecord]]:
    """Train, valid, calib and test, oldest first.

    - Bootstrap records always train.
    - The real login pages are fetched again and again, so a time cut would
      put every brand in training. Instead each brand's site goes to test,
      calib or train for good, by a hash of its domain, so the report's
      false-positive rate on real logins is for brands never trained on.
      Each login URL counts once, by its newest fetch.
    - Other collected records are cut by `first_seen`: the newest `test_frac`
      tests, the `calib_frac` before it calibrates and sets thresholds, the
      `valid_frac` before that stops training early.
    - Then a record whose domain or page already appears in an earlier split
      is dropped, so no group crosses splits.
    """
    boot, logins, dated = [], [], []
    for r in records:
        if r.source == "bootstrap":
            boot.append(r)
        elif r.reference_login:
            logins.append(r)
        else:
            dated.append(r)
    logins = _newest_per_url(logins)
    dated.sort(key=lambda r: r.first_seen)
    n = len(dated)
    n_test, n_calib, n_valid = (int(round(n * f)) for f in (test_frac, calib_frac, valid_frac))
    cut_test = n - n_test
    cut_calib = cut_test - n_calib
    cut_valid = cut_calib - n_valid
    parts = [
        boot + dated[:cut_valid],
        dated[cut_valid:cut_calib],
        dated[cut_calib:cut_test],
        dated[cut_test:],
    ]
    for r in logins:
        parts[_login_part(r.domain)].append(r)
    seen_domains: set[str] = set()
    seen_pages: set[str] = set()
    out = []
    for part in parts:
        kept = [r for r in part if r.domain not in seen_domains and (r.page_hash is None or r.page_hash not in seen_pages)]
        kept.sort(key=lambda r: r.first_seen)
        seen_domains.update(r.domain for r in kept)
        seen_pages.update(r.page_hash for r in kept if r.page_hash)
        out.append(kept)
    return out[0], out[1], out[2], out[3]


@dataclass
class UrlSplit:
    X: np.ndarray
    y: np.ndarray
    first_seen: np.ndarray
    group: np.ndarray  # registered domain, as str
    missed_by_feeds: np.ndarray  # 1.0, 0.0 or NaN (not looked up)
    reference_login: np.ndarray
    page_used: np.ndarray
    # Row -> index of the record it came from; augmented rows repeat one.
    source_index: np.ndarray = field(default_factory=lambda: np.zeros(0, dtype=np.int64))

    def __len__(self) -> int:
        return len(self.y)


def to_split(records: list[UrlRecord], augment_blank_frac: float = 0.0, seed: int = 7) -> UrlSplit:
    """Featurise records. Pages that were down or redirected to a real site
    are scored on the address alone. With `augment_blank_frac`, that share of
    rows is copied again with the page features blanked, so the model learns
    to score a link whose page it can't see."""
    n = len(records)
    X = np.empty((n, FEATURE_DIM), dtype=np.float32)
    page_used = np.zeros(n, dtype=bool)
    for i, r in enumerate(records):
        html = r.html if r.status == "ok" else None
        url, final, redirects = r.route
        e = extract(url, final, redirects, html)
        X[i] = e.vector
        page_used[i] = e.page_used
    y = np.array([r.label for r in records], dtype=np.int8)
    first_seen = np.array([r.first_seen for r in records], dtype=np.int64)
    group = np.array([r.domain for r in records], dtype=object)
    missed = np.array(
        [np.nan if r.missed_by_feeds is None else float(bool(r.missed_by_feeds)) for r in records], dtype=np.float32
    )
    ref = np.array([r.reference_login for r in records], dtype=bool)
    src = np.arange(n, dtype=np.int64)

    n_extra = int(round(n * augment_blank_frac))
    if n_extra:
        pick = np.random.default_rng(seed).choice(n, size=n_extra, replace=False)
        X = np.concatenate([X, np.stack([blank_page(X[i]) for i in pick])])
        y, first_seen, group, missed, ref = (np.concatenate([a, a[pick]]) for a in (y, first_seen, group, missed, ref))
        page_used = np.concatenate([page_used, np.zeros(n_extra, dtype=bool)])
        src = np.concatenate([src, pick])
    return UrlSplit(X, y, first_seen, group, missed, ref, page_used, src)
