"""The collector: new phishing links once, honest labels, a benign mix, a disk cap."""

import gzip
import json

from url_fixtures import login_page, phish_page, plain_page
from verdyx_ml.collect_urls import Collector, Feed, FeedLookups, parse_lines
from verdyx_ml.safe_fetch import Fetched
from verdyx_ml.url_dataset import read_shards
from verdyx_ml.url_features import URL_FEATURES

DAY = 86_400
T0 = 1_780_000_000  # 2026-05-28


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


def page_fetcher(pages=None, fail=()):
    """Every URL fetches its own page; `pages` overrides, `fail` errors."""
    calls = []

    def fetch(url, **kwargs):
        calls.append(url)
        if url in fail:
            return Fetched(final_url=url, redirects=[], status=0, html=None, error="timed out")
        if pages and url in pages:
            return pages[url]
        return Fetched(final_url=url, redirects=[], status=200, html=phish_page("paypal").encode(), error=None)

    fetch.calls = calls
    return fetch


def feed(lines):
    return Feed("testfeed", "https://feed.example/list.txt", parse_lines), {"https://feed.example/list.txt": "\n".join(lines)}


def collector(tmp_path, feeds_text, **kw):
    f, texts = feeds_text
    kw.setdefault("fetcher", page_fetcher())
    kw.setdefault("now", Clock())
    return Collector(
        tmp_path, [f], feed_reader=lambda url: texts[url],
        tranco_loader=lambda: [f"site{i}.org" for i in range(100)],
        login_pages=[f"https://www.brand{i}.com/login" for i in range(10)], **kw,
    )  # fmt: skip


def test_new_phishing_links_are_stored_once(tmp_path):
    ft = feed(["https://a.top/x", "https://b.top/y", "# comment", ""])
    c = collector(tmp_path, ft)
    assert c.poll_feeds() == 2
    assert c.poll_feeds() == 0
    again = collector(tmp_path, ft)  # a restart
    assert again.poll_feeds() == 0
    records = list(read_shards(tmp_path))
    assert sorted(r.url for r in records) == ["https://a.top/x", "https://b.top/y"]
    assert all(r.label == 1 and r.source == "testfeed" and r.status == "ok" and r.html for r in records)


def test_link_redirecting_to_the_real_brand_is_kept_address_only(tmp_path):
    to_brand = Fetched(
        final_url="https://www.paypal.com/signin", redirects=["https://pp-verify.top/"],
        status=200, html=login_page("paypal").encode(), error=None,
    )  # fmt: skip
    c = collector(tmp_path, feed(["https://pp-verify.top/"]), fetcher=page_fetcher({"https://pp-verify.top/": to_brand}))
    c.poll_feeds()
    (r,) = read_shards(tmp_path)
    assert r.status == "redirected_away" and r.html is None and r.label == 1
    assert r.final_url == "https://www.paypal.com/signin"


def test_a_failed_fetch_is_stored_as_down(tmp_path):
    c = collector(tmp_path, feed(["https://gone.top/"]), fetcher=page_fetcher(fail={"https://gone.top/"}))
    c.poll_feeds()
    (r,) = read_shards(tmp_path)
    assert r.status == "down" and r.html is None


def test_an_error_page_is_stored_as_down(tmp_path):
    taken_down = Fetched(final_url="https://x.top/", redirects=[], status=404, html=b"<h1>Not found</h1>", error=None)
    c = collector(tmp_path, feed(["https://x.top/"]), fetcher=page_fetcher({"https://x.top/": taken_down}))
    c.poll_feeds()
    (r,) = read_shards(tmp_path)
    assert r.status == "down"


def test_benign_mix_is_half_reference_logins(tmp_path):
    def fetch(url, **kwargs):
        html = plain_page().replace("/notes/2", url.rstrip("/") + "/more") if not url.endswith("/more") else plain_page()
        return Fetched(final_url=url, redirects=[], status=200, html=html.encode(), error=None)

    c = collector(tmp_path, feed([]), fetcher=fetch)
    assert c.sample_benign(10) == 10
    records = list(read_shards(tmp_path))
    assert len(records) == 10 and all(r.label == 0 for r in records)
    assert sum(r.reference_login for r in records) == 5
    # Tranco sites give the home page and one deeper page on the same site.
    assert any(r.url.endswith("/more") for r in records if not r.reference_login)
    # Logins go round-robin, and carry on from there after a restart.
    c2 = collector(tmp_path, feed([]), fetcher=fetch)
    c2.sample_benign(2)
    logins = [r.url for r in read_shards(tmp_path) if r.reference_login]
    assert logins == [f"https://www.brand{i}.com/login" for i in range(6)]


def test_shard_per_day_and_cap_deletes_oldest_first(tmp_path):
    clock = Clock()
    for day in range(3):
        clock.t = T0 + day * DAY
        c = collector(tmp_path, feed([f"https://d{day}-{i}.top/" for i in range(5)]), now=clock)
        c.poll_feeds()
    shards = sorted(p.name for p in tmp_path.glob("*.jsonl.gz"))
    assert shards == ["2026-05-28.jsonl.gz", "2026-05-29.jsonl.gz", "2026-05-30.jsonl.gz"]
    size = (tmp_path / shards[0]).stat().st_size
    c = collector(tmp_path, feed([]), now=clock, max_bytes_on_disk=size * 2 + size // 2)
    deleted = c.enforce_disk_cap()
    assert [p.name for p in deleted] == ["2026-05-28.jsonl.gz"]
    assert sorted(p.name for p in tmp_path.glob("*.jsonl.gz")) == shards[1:]


def test_missed_by_feeds_is_none_without_keys_and_never_a_feature(tmp_path):
    c = collector(tmp_path, feed(["https://a.top/"]), lookups=FeedLookups(None, None))
    c.poll_feeds()
    (r,) = read_shards(tmp_path)
    assert r.missed_by_feeds is None
    for info in URL_FEATURES.infos():
        name = info.name.lower()
        assert not any(w in name for w in ("feed", "missed", "listed", "domain age", "registered on"))


def test_lookups_say_missed_only_when_every_lookup_found_nothing():
    calls = []

    def post(url, data, headers):
        calls.append(url)
        if "urlhaus" in url:
            return {"query_status": "no_results"}
        return {}

    assert FeedLookups("k1", "k2", post=post).missed("https://a.top/") is True
    assert len(calls) == 2

    def listed(url, data, headers):
        return {"query_status": "ok"} if "urlhaus" in url else {}

    assert FeedLookups("k1", "k2", post=listed).missed("https://a.top/") is False

    def broken(url, data, headers):
        raise OSError("down")

    assert FeedLookups("k1", None, post=broken).missed("https://a.top/") is None
    assert FeedLookups(None, None, post=broken).missed("https://a.top/") is None


def test_shard_lines_have_the_dataset_fields(tmp_path):
    c = collector(tmp_path, feed(["https://a.top/"]), now=Clock(T0 + 5))
    c.poll_feeds()
    (path,) = tmp_path.glob("*.jsonl.gz")
    obj = json.loads(gzip.open(path, "rt").readline())
    for key in ("url", "final_url", "redirects", "html_gz_b64", "first_seen", "fetched_at", "label", "source", "status", "http_status", "missed_by_feeds", "reference_login"):
        assert key in obj
    assert obj["first_seen"] == T0 + 5
