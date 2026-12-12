"""Features of a URL and the page it served, for the URL model.

Training and the ML service both call `extract`, so a page is turned into the
same numbers in both places. The vector has two parts:

- **Address features**, from the URL, the redirects and the final URL. They
  are always present.
- **Page features**, from the HTML. When there is no page (the site was down,
  or the link redirected to the real brand), they are NaN, which LightGBM
  treats as missing, so one model scores with and without a page.

Feed results and domain age are deliberately not features: the first would
teach the model to copy the feeds it is meant to back up, and the second is
missing from the bootstrap data in a way that would leak the data source.

Every input is untrusted. Broken URLs and hostile HTML give a vector, never
an exception: parsing stops where it fails and keeps what it found so far.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import tldextract
from sklearn.utils import murmurhash3_32

from .featureset import FeatureInfo, FeatureSet

FEATURE_VERSION = 1
MAX_HTML_BYTES = 524_288
TOKEN_BUCKETS = 1024
_TOKEN_SEED = 20261211

DATA_DIR = Path(__file__).resolve().parent / "data"


# ── Shared lists ──────────────────────────────────────────────────────────────


@lru_cache(maxsize=1)
def _lists() -> dict:
    return json.loads((DATA_DIR / "url_lists.json").read_text())


@lru_cache(maxsize=1)
def _popular() -> frozenset[str]:
    lines = (DATA_DIR / "popular_domains.txt").read_text().splitlines()
    return frozenset(l.strip() for l in lines if l.strip() and not l.startswith("#"))


# The bundled public-suffix snapshot only: never fetched, so a domain splits
# the same way on every machine and in every year. Private suffixes (github.io,
# blogspot.com) count, so each site on them is its own registered domain.
_TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
_TLD_PUBLIC = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


@lru_cache(maxsize=8192)
def registered_domain(host: str) -> str:
    """The site a host belongs to: `www.amazon.co.uk` -> `amazon.co.uk`,
    `a.github.io` -> `a.github.io`. An IP address or a bare name is itself."""
    host = (host or "").strip().strip(".").lower()
    if not host or _ip(host) is not None:
        return host
    ext = _TLD(host)
    return ext.top_domain_under_public_suffix or host


def _site_label(host: str) -> str:
    """The name before the public suffix, as the Rust scanner's `site_label`."""
    if _ip(host) is not None:
        return ""
    return _TLD_PUBLIC(host).domain


def _has_suffix(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def storage_host(host: str) -> bool:
    if any(_has_suffix(host, s) for s, _ in _lists()["storage_suffixes"]):
        return True
    if _has_suffix(host, "amazonaws.com") and any(
        l == "s3" or l.startswith("s3-") for l in host.split(".")
    ):
        return True
    return _has_suffix(host, "oraclecloud.com") and host.startswith("objectstorage.")


def free_host(host: str) -> bool:
    return any(_has_suffix(host, s) for s, _ in _lists()["free_host_suffixes"])


def _is_popular(host: str) -> bool:
    rest = host
    while True:
        if rest in _popular():
            return True
        _, _, parent = rest.partition(".")
        if "." not in parent:
            return False
        rest = parent


def is_brand_or_popular(host: str) -> bool:
    """A well-known site or a brand's own site. Shared hosting and cloud
    storage never are, however popular the provider."""
    host = (host or "").strip(".").lower()
    if not host or storage_host(host) or free_host(host):
        return False
    label = _site_label(host)
    lists = _lists()
    return (
        _is_popular(host)
        or label in lists["impersonated_brands"]
        or label in lists["brand_owned_sites"]
    )


def _owns_brand(host: str, brand: str) -> bool:
    """Whether the host is the brand's own site, as the Rust scanner decides."""
    if not host or storage_host(host) or free_host(host):
        return False
    label = _site_label(host)
    return label == brand or label in _lists()["brand_owned_sites"] or _is_popular(host)


def _names_brand(text: str, brand: str) -> bool:
    if brand in _lists()["word_brands"]:
        return any(w == brand or w == brand + "id" for w in re.split(r"[^a-z]+", text))
    return brand in text


def brands_named(text: str) -> list[str]:
    """Brands named in free text ("Sign in to PayPal", "SignInPayPal.html")."""
    lower = (text or "").lower()
    compact = re.sub(r"[^a-z0-9]", "", lower)
    out = []
    for brand in _lists()["impersonated_brands"]:
        if brand in _lists()["word_brands"]:
            if _names_brand(lower, brand):
                out.append(brand)
        elif brand in compact:
            out.append(brand)
    return out


# ── Layout ────────────────────────────────────────────────────────────────────

LOGIN_WORDS = (
    "login", "log-in", "signin", "sign-in", "logon", "verify", "verification", "secure",
    "account", "update", "confirm", "wallet", "auth", "password", "billing", "support",
    "unlock", "suspend", "recover", "webscr", "session",
)  # fmt: skip

TLDS = (
    "com", "net", "org", "info", "io", "co", "app", "dev", "xyz", "top", "online", "site",
    "shop", "store", "live", "click", "link", "buzz", "icu", "cfd", "sbs", "rest", "lol",
    "me", "tk", "ml", "ga", "cf", "gq", "ru", "cn", "br", "in", "uk", "de", "fr", "it",
    "es", "nl", "au", "ca", "jp", "us", "edu", "gov",
)  # fmt: skip

EXFIL_PATTERNS = (
    r"api\.telegram\.org/bot",
    r"discord(?:app)?\.com/api/webhooks",
    r"formspree\.io",
    r"getform\.io",
    r"formsubmit\.co",
    r"submit-form\.com",
    r"hooks\.slack\.com",
    r"script\.google\.com/macros",
    r"ngrok(?:-free)?\.(?:io|app)",
    r"webhook\.site",
)
_EXFIL = re.compile("|".join(EXFIL_PATTERNS), re.I)
_BASE64 = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
_WORD = re.compile(r"[a-z][a-z0-9]{1,24}")

# (group, name). Order is the vector layout; append only, and bump
# FEATURE_VERSION when this changes.
_ADDRESS = [
    ("address", "URL length"),
    ("address", "host length"),
    ("address", "path length"),
    ("address", "query length"),
    ("address", "digits in the URL"),
    ("address", "hyphens in the host"),
    ("address", "dots in the host"),
    ("address", "subdomain levels"),
    ("address", "@ in the URL"),
    ("address", "// in the path"),
    ("address", "percent escapes"),
    ("address", "path entropy"),
    ("address", "sign-in words in the host"),
    ("address", "sign-in words in the path"),
    ("address", "brand in the host but not the brand's site"),
    ("address", "brand in the path but not the brand's site"),
    ("address", "https"),
    ("address", "submitted URL length"),
    ("host", "IP address host"),
    ("host", "punycode host"),
    ("host", "non-standard port"),
    ("host", "host entropy"),
    ("host", "cloud storage host"),
    ("host", "free hosting host"),
    ("host", "well-known site"),
    *[("host", f"top-level domain .{t}") for t in TLDS],
    ("host", "top-level domain other"),
    ("redirect", "redirects"),
    ("redirect", "final site differs from the submitted one"),
]
_PAGE = [
    ("form", "forms"),
    ("form", "password fields"),
    ("form", "email fields"),
    ("form", "inputs"),
    ("form", "hidden inputs"),
    ("form", "form sends data to another site"),
    ("form", "form with no destination"),
    ("form", "form sends data by email"),
    ("form", "known exfiltration endpoint"),
    ("links", "links"),
    ("links", "share of links to other sites"),
    ("links", "share of links going nowhere"),
    ("links", "favicon from another site"),
    ("links", "iframes"),
    ("brand", "brand in the title but not the brand's site"),
    ("brand", "brand in the text but not the brand's site"),
    ("brand", "brands named in the text"),
    ("script", "scripts"),
    ("script", "scripts from other sites"),
    ("script", "atob"),
    ("script", "unescape"),
    ("script", "eval"),
    ("script", "fromCharCode"),
    ("script", "long base64 strings"),
    ("script", "meta refresh"),
    ("text", "visible text length"),
    ("text", "title length"),
]
PAGE_GROUPS = frozenset({"form", "links", "brand", "script", "text"})

GROUP_LABELS = {
    "address": "the address",
    "host": "the host",
    "redirect": "redirects",
    "form": "the page's forms",
    "links": "the page's links",
    "brand": "brand names on the page",
    "script": "the page's scripts",
    "text": "the page's words",
}


@lru_cache(maxsize=1)
def feature_infos() -> tuple[FeatureInfo, ...]:
    out = [FeatureInfo(i, g, n) for i, (g, n) in enumerate(_ADDRESS + _PAGE)]
    for b in range(TOKEN_BUCKETS):
        out.append(FeatureInfo(len(out), "text", f"title and label words bucket {b}", ("words", b, TOKEN_BUCKETS)))
    return tuple(out)


FEATURE_DIM = len(_ADDRESS) + len(_PAGE) + TOKEN_BUCKETS
_PAGE_START = len(_ADDRESS)


@lru_cache(maxsize=1)
def _page_idx() -> np.ndarray:
    return np.array([i.index for i in feature_infos() if i.group in PAGE_GROUPS], dtype=np.int64)


def page_indices() -> np.ndarray:
    return _page_idx().copy()


def blank_page(vector: np.ndarray) -> np.ndarray:
    out = np.array(vector, dtype=np.float32, copy=True)
    out[_page_idx()] = np.nan
    return out


def _bucket(token: str) -> int:
    return murmurhash3_32(token, seed=_TOKEN_SEED, positive=True) % TOKEN_BUCKETS


def describe_feature(info: FeatureInfo, value: float, raw: dict) -> str:
    if info.hashed is not None:
        words = [w for w in raw.get("words", []) if _bucket(w) == info.hashed[1]][:5]
        return f"title and label words: {', '.join(words)}" if words else f"{info.name} (absent)"
    if math.isnan(value):
        return f"{info.name} (no page)"
    if info.name.startswith("share of") or "entropy" in info.name:
        return f"{info.name} = {value:.2f}"
    if info.name.startswith("top-level domain ") or value in (0.0, 1.0) and _is_flag(info):
        return info.name if value else f"no {info.name}"
    return f"{info.name} = {int(value) if float(value).is_integer() else round(value, 3)}"


_FLAG_NAMES = {
    "@ in the URL", "// in the path", "https", "IP address host", "punycode host",
    "non-standard port", "cloud storage host", "free hosting host", "well-known site",
    "final site differs from the submitted one", "form sends data to another site",
    "form with no destination", "form sends data by email", "known exfiltration endpoint",
    "favicon from another site", "brand in the title but not the brand's site",
    "brand in the text but not the brand's site", "brand in the host but not the brand's site",
    "brand in the path but not the brand's site", "meta refresh",
}  # fmt: skip


def _is_flag(info: FeatureInfo) -> bool:
    return info.name in _FLAG_NAMES


URL_FEATURES = FeatureSet(
    name="url",
    version=FEATURE_VERSION,
    dim=FEATURE_DIM,
    infos=feature_infos,
    describe=describe_feature,
    group_labels=GROUP_LABELS,
)


# ── Extraction ────────────────────────────────────────────────────────────────


@dataclass
class UrlExtraction:
    vector: np.ndarray  # float32 [FEATURE_DIM]
    raw: dict
    page_used: bool


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


@dataclass
class _Url:
    text: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str


def _split(url: str) -> _Url:
    url = (url or "").strip()
    try:
        p = urlsplit(url if "://" in url else "http://" + url)
        host = (p.hostname or "").lower()
        try:
            port = p.port
        except ValueError:
            port = None
        return _Url(url, p.scheme.lower(), host, port, p.path, p.query)
    except ValueError:
        return _Url(url, "", "", None, "", "")


def _host_of(link: str, base_host: str) -> str | None:
    """The host a link points to; None for a same-page or non-web link."""
    link = link.strip()
    low = link.lower()
    if low.startswith(("http://", "https://", "//")):
        try:
            return (urlsplit(link if not link.startswith("//") else "http:" + link).hostname or "").lower()
        except ValueError:
            return ""
    return base_host if low and not low.startswith(("#", "javascript:", "mailto:", "data:")) else None


def _other_site(link_host: str | None, host: str) -> bool:
    if link_host is None or not link_host:
        return False
    return registered_domain(link_host) != registered_domain(host)


class _PageParser(HTMLParser):
    def __init__(self, host: str):
        super().__init__(convert_charrefs=True)
        self.host = host
        self.forms = 0
        self.password = 0
        self.email = 0
        self.inputs = 0
        self.hidden = 0
        self.form_offsite = 0
        self.form_empty = 0
        self.form_mailto = 0
        self.links = 0
        self.links_offsite = 0
        self.links_null = 0
        self.favicon_offsite = 0
        self.iframes = 0
        self.scripts = 0
        self.scripts_offsite = 0
        self.meta_refresh = 0
        self.title = ""
        self.labels: list[str] = []
        self.text: list[str] = []
        self.script_text: list[str] = []
        self.urls: list[str] = []
        self._in = ""

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs if k}
        if tag == "form":
            self.forms += 1
            action = a.get("action", "").strip()
            self.urls.append(action)
            low = action.lower()
            if not action or low in ("#", "about:blank") or low.startswith("javascript:"):
                self.form_empty += 1
            elif low.startswith("mailto:"):
                self.form_mailto += 1
            elif _other_site(_host_of(action, self.host), self.host):
                self.form_offsite += 1
        elif tag == "input":
            self.inputs += 1
            kind = a.get("type", "text").lower()
            if kind == "password":
                self.password += 1
            elif kind == "email" or "email" in a.get("name", "").lower():
                self.email += 1
            elif kind == "hidden":
                self.hidden += 1
            if a.get("placeholder"):
                self.labels.append(a["placeholder"])
        elif tag == "a":
            href = a.get("href", "")
            self.links += 1
            self.urls.append(href)
            low = href.strip().lower()
            if not low or low == "#" or low.startswith("javascript:"):
                self.links_null += 1
            elif _other_site(_host_of(href, self.host), self.host):
                self.links_offsite += 1
        elif tag == "link" and "icon" in a.get("rel", "").lower():
            if _other_site(_host_of(a.get("href", ""), self.host), self.host):
                self.favicon_offsite = 1
        elif tag in ("iframe", "frame"):
            self.iframes += 1
            self.urls.append(a.get("src", ""))
        elif tag == "script":
            self.scripts += 1
            src = a.get("src", "")
            if src:
                self.urls.append(src)
                if _other_site(_host_of(src, self.host), self.host):
                    self.scripts_offsite += 1
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = 1
        if tag in ("title", "label", "script", "style", "button"):
            self._in = tag

    def handle_endtag(self, tag):
        if tag == self._in:
            self._in = ""

    def handle_data(self, data):
        if self._in == "title":
            self.title += data
        elif self._in == "script":
            self.script_text.append(data)
        elif self._in == "style":
            return
        else:
            if self._in in ("label", "button"):
                self.labels.append(data)
            if data.strip():
                self.text.append(data.strip())


def _decode(html: str | bytes) -> str:
    if isinstance(html, str):
        html = html.encode("utf-8", errors="replace")
    return html[:MAX_HTML_BYTES].decode("utf-8", errors="replace")


def _parse(html: str, host: str) -> _PageParser:
    p = _PageParser(host)
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001 — hostile HTML: keep what was parsed
        pass
    return p


def _address(u: _Url, submitted: _Url, redirects: list[str]) -> tuple[list[float], dict]:
    host = u.host
    ip = _ip(host) is not None
    labels = [l for l in host.split(".") if l]
    rd = registered_domain(host)
    sub_levels = 0 if ip or not rd else max(0, len(labels) - len(rd.split(".")))
    host_l, path_l = host.lower(), (u.path + "?" + u.query).lower()
    brands_host = [b for b in _lists()["impersonated_brands"] if _names_brand(host_l, b)]
    brand_host = int(any(not _owns_brand(host, b) for b in brands_host))
    brand_path = int(any(not _owns_brand(host, b) for b in brands_named(path_l)))
    tld = "" if ip else host.rsplit(".", 1)[-1]
    sub_rd = registered_domain(submitted.host)
    raw = {
        "host": host,
        "ip_host": int(ip),
        "punycode_host": int(any(l.startswith("xn--") for l in labels)),
        "storage_host": int(bool(host) and storage_host(host)),
        "free_host": int(bool(host) and free_host(host)),
        "well_known_site": int(is_brand_or_popular(host)),
        "brand_in_host_not_site": brand_host,
        "brand_in_path_not_site": brand_path,
        "redirects": len(redirects),
        "final_domain_differs": int(bool(sub_rd) and bool(rd) and sub_rd != rd),
    }
    values = [
        len(u.text),
        len(host),
        len(u.path),
        len(u.query),
        sum(c.isdigit() for c in u.text),
        host.count("-"),
        host.count("."),
        sub_levels,
        int("@" in u.text),
        int("//" in u.path),
        u.text.count("%"),
        _entropy(u.path),
        sum(w in host_l for w in LOGIN_WORDS),
        sum(w in path_l for w in LOGIN_WORDS),
        brand_host,
        brand_path,
        int(u.scheme == "https"),
        len(submitted.text),
        raw["ip_host"],
        raw["punycode_host"],
        int(u.port is not None and u.port not in (80, 443)),
        _entropy(host),
        raw["storage_host"],
        raw["free_host"],
        raw["well_known_site"],
        *[int(tld == t) for t in TLDS],
        int(bool(tld) and tld not in TLDS),
        raw["redirects"],
        raw["final_domain_differs"],
    ]
    return values, raw


def _page(html: str | bytes, host: str) -> tuple[list[float], dict, list[str]]:
    text_html = _decode(html)
    p = _parse(text_html, host)
    scripts = "\n".join(p.script_text)
    visible = " ".join(p.text)
    title = " ".join(p.title.split())
    exfil = int(bool(_EXFIL.search(scripts)) or any(_EXFIL.search(u or "") for u in p.urls))
    title_brands = [b for b in brands_named(title) if not _owns_brand(host, b)]
    text_brands = brands_named(visible[:20_000])
    raw = {
        "form_count": p.forms,
        "password_fields": p.password,
        "form_posts_offsite": int(p.form_offsite > 0),
        "exfil_endpoint": exfil,
        "brand_in_title_not_host": int(bool(title_brands)),
        "atob": int("atob(" in scripts),
        "eval": int("eval(" in scripts),
        "long_base64": len(_BASE64.findall(text_html)),
        "title": title[:200],
    }
    links = max(p.links, 1)
    values = [
        p.forms,
        p.password,
        p.email,
        p.inputs,
        p.hidden,
        raw["form_posts_offsite"],
        int(p.form_empty > 0),
        int(p.form_mailto > 0),
        exfil,
        p.links,
        p.links_offsite / links if p.links else 0.0,
        p.links_null / links if p.links else 0.0,
        p.favicon_offsite,
        p.iframes,
        raw["brand_in_title_not_host"],
        int(any(not _owns_brand(host, b) for b in text_brands)),
        len(text_brands),
        p.scripts,
        p.scripts_offsite,
        raw["atob"],
        int("unescape(" in scripts),
        raw["eval"],
        int("fromCharCode" in scripts),
        raw["long_base64"],
        p.meta_refresh,
        len(visible),
        len(title),
    ]
    words = _WORD.findall((title + " " + " ".join(p.labels)).lower())
    return values, raw, words


def extract(
    url: str,
    final_url: str | None = None,
    redirects: list[str] | None = None,
    html: str | bytes | None = None,
) -> UrlExtraction:
    """Features of `url`, as fetched: the redirect chain, the final URL and
    the page, when there is one. Never raises on bad input."""
    redirects = list(redirects or [])
    submitted = _split(url)
    final = _split(final_url) if final_url else submitted
    vec = np.full(FEATURE_DIM, np.nan, dtype=np.float32)
    addr, raw = _address(final, submitted, redirects)
    vec[:_PAGE_START] = addr
    page_used = html is not None
    raw["words"] = []
    if page_used:
        page, page_raw, words = _page(html, final.host)
        vec[_PAGE_START : _PAGE_START + len(page)] = page
        start = _PAGE_START + len(_PAGE)
        vec[start : start + TOKEN_BUCKETS] = 0.0
        for w in words:
            vec[start + _bucket(w)] += 1.0
        raw.update(page_raw)
        raw["words"] = sorted(set(words))
    else:
        raw.update(
            form_count=0, password_fields=0, form_posts_offsite=0, exfil_endpoint=0,
            brand_in_title_not_host=0, atob=0, eval=0, long_base64=0,
        )  # fmt: skip
    return UrlExtraction(vector=vec, raw=raw, page_used=page_used)
