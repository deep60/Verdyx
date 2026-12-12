"""The lists the URL model shares with the Rust scanner, and the real login pages."""

import json
from pathlib import Path
from urllib.parse import urlsplit

import tldextract

DATA = Path(__file__).resolve().parent.parent / "verdyx_ml" / "data"
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _login_pages():
    extras, urls = set(), []
    for line in (DATA / "login_pages.txt").read_text().splitlines():
        line = line.strip()
        if line.startswith("# extra-brands:"):
            extras.update(line.split(":", 1)[1].split())
        elif line and not line.startswith("#"):
            urls.append(line)
    return extras, urls


def test_url_lists_has_every_key():
    lists = json.loads((DATA / "url_lists.json").read_text())
    for key in ("impersonated_brands", "brand_owned_sites", "word_brands"):
        assert lists[key] and all(isinstance(s, str) for s in lists[key])
    for key in ("storage_suffixes", "free_host_suffixes"):
        assert lists[key] and all(len(pair) == 2 for pair in lists[key])


def test_login_pages_are_https_urls_of_known_brands():
    lists = json.loads((DATA / "url_lists.json").read_text())
    brands = set(lists["impersonated_brands"]) | set(lists["brand_owned_sites"])
    extras, urls = _login_pages()
    unknown = []
    for url in urls:
        parts = urlsplit(url)
        assert parts.scheme == "https" and parts.hostname, url
        label = _EXTRACT(parts.hostname).domain
        if label not in brands and label not in extras:
            unknown.append((url, label))
    assert not unknown, unknown


def test_login_pages_has_enough_and_no_duplicates():
    _, urls = _login_pages()
    assert len(urls) >= 250
    assert len(urls) == len(set(urls))
