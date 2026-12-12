"""The URL dataset: reading shards and the bootstrap, dedupe, and honest splits."""

import base64
import gzip
import json
import random

import numpy as np

from url_fixtures import login_page, phish_page, plain_page, unique_text
from verdyx_ml.url_dataset import (
    UrlRecord,
    dedupe,
    read_bootstrap,
    read_shards,
    time_group_split,
    to_split,
)
from verdyx_ml.url_features import page_indices, registered_domain

DAY = 86_400
T0 = 1_780_000_000


def rec(url, label, day, html=None, source="openphish", status="ok", reference_login=False):
    return UrlRecord(
        url=url, final_url=None, redirects=[], html=html, first_seen=T0 + day * DAY,
        label=label, source=source, status=status, missed_by_feeds=None,
        reference_login=reference_login,
    )  # fmt: skip


def _group(r):
    return registered_domain(r.final_url or r.url)


def test_no_group_crosses_splits():
    rng = random.Random(1)
    records = []
    for i in range(300):  # one kit on three domains, over six weeks
        d = ["kit-a.top", "kit-b.top", "kit-c.top"][i % 3]
        records.append(rec(f"https://{d}/p{i}", 1, rng.randrange(42), html=phish_page("paypal") + unique_text(i)))
    for i in range(400):
        records.append(rec(f"https://site{i}.org/", 0, rng.randrange(42), html=plain_page() + unique_text(i), source="tranco"))
    for i in range(40):  # the same real login pages, fetched again every few days
        b = ["paypal", "amazon", "netflix", "dropbox"][i % 4]
        records.append(rec(f"https://www.{b}.com/login", 0, i, html=login_page(b) + unique_text(i), source="login", reference_login=True))
    splits = time_group_split(records)
    groups = [{_group(r) for r in s} for s in splits]
    for a in range(4):
        for b in range(a + 1, 4):
            assert not groups[a] & groups[b], (a, b, groups[a] & groups[b])
    assert all(len(s) for s in splits)


def test_same_page_on_two_domains_stays_on_one_side():
    page = phish_page("paypal")
    records = [rec(f"https://kit{i}.top/", 1, i, html=page) for i in range(40)]
    records += [rec(f"https://ok{i}.org/", 0, i, html=plain_page() + unique_text(i)) for i in range(40)]
    train, valid, calib, test = time_group_split(records)
    phish_sides = [s for s in (train, valid, calib, test) if any(r.label for r in s)]
    assert len(phish_sides) == 1


def test_bootstrap_only_trains():
    records = [rec(f"https://boot{i}.org/", i % 2, 0, source="bootstrap") for i in range(50)]
    records += [rec(f"https://new{i}.org/", i % 2, 1 + i % 30) for i in range(200)]
    train, valid, calib, test = time_group_split(records)
    for s in (valid, calib, test):
        assert not any(r.source == "bootstrap" for r in s)
    assert sum(r.source == "bootstrap" for r in train) == 50


def test_splits_are_oldest_first():
    records = [rec(f"https://s{i}.org/", i % 2, i) for i in range(200)]
    train, valid, calib, test = time_group_split(records)
    assert max(r.first_seen for r in train) <= min(r.first_seen for r in valid)
    assert max(r.first_seen for r in calib) <= min(r.first_seen for r in test)


def test_reference_logins_of_a_brand_never_train_and_test():
    records = [rec(f"https://www.b{i % 20}.com/login", 0, i, html=login_page("x") + unique_text(i), reference_login=True) for i in range(200)]
    records += [rec(f"https://s{i}.org/", i % 2, i % 30) for i in range(200)]
    train, valid, calib, test = time_group_split(records)
    tr = {_group(r) for r in train if r.reference_login}
    te = {_group(r) for r in test if r.reference_login}
    assert te and not tr & te


def test_dedupe_keeps_one_per_domain_and_page():
    page = phish_page("paypal")
    records = [
        rec("https://kit.top/a", 1, 0, html=page),
        rec("https://kit.top/b", 1, 1, html=page.replace("\n", "\n   ")),  # whitespace only
        rec("https://kit.top/c", 1, 2, html=page + "<p>other</p>"),
        rec("https://other.top/a", 1, 3, html=page),
        rec("https://kit.top/d", 1, 4, html=None),
        rec("https://kit.top/e", 1, 5, html=None),
    ]
    kept = dedupe(records)
    assert [r.url for r in kept] == ["https://kit.top/a", "https://kit.top/c", "https://other.top/a", "https://kit.top/d"]


def test_augmentation_blanks_exactly_the_requested_share():
    records = [rec(f"https://s{i}.org/", i % 2, 0, html=plain_page()) for i in range(1000)]
    split = to_split(records, augment_blank_frac=0.15)
    assert split.X.shape[0] == 1150
    extra = split.X[1000:]
    assert np.isnan(extra[:, page_indices()]).all()
    assert not split.page_used[1000:].any() and split.page_used[:1000].all()
    assert split.y[1000:].sum() == split.y[np.asarray(split.source_index[1000:])].sum()


def test_down_and_redirected_pages_are_address_only():
    records = [
        rec("https://a.top/", 1, 0, html=phish_page("paypal"), status="down"),
        rec("https://b.top/", 1, 0, html=phish_page("paypal"), status="redirected_away"),
        rec("https://c.top/", 1, 0, html=phish_page("paypal")),
    ]
    split = to_split(records)
    assert split.page_used.tolist() == [False, False, True]


def _write_shard(path, lines):
    with gzip.open(path, "wt") as f:
        f.write("\n".join(lines))


def _line(i, html="<title>x</title>"):
    return json.dumps({
        "url": f"https://s{i}.org/", "final_url": f"https://s{i}.org/", "redirects": [],
        "html_gz_b64": base64.b64encode(gzip.compress(html.encode())).decode(),
        "first_seen": T0 + i, "fetched_at": T0 + i, "label": 1, "source": "openphish",
        "status": "ok", "http_status": 200, "missed_by_feeds": True, "reference_login": False,
    })  # fmt: skip


def test_reads_shards_and_tolerates_a_truncated_line(tmp_path):
    lines = [_line(i) for i in range(5)]
    lines[-1] = lines[-1][: len(lines[-1]) // 2]  # the collector was killed mid-write
    _write_shard(tmp_path / "2026-12-11.jsonl.gz", lines)
    got = list(read_shards(tmp_path))
    assert [r.url for r in got] == [f"https://s{i}.org/" for i in range(4)]
    assert got[0].html == "<title>x</title>" and got[0].missed_by_feeds is True


def test_reads_a_shard_cut_off_mid_gzip(tmp_path):
    _write_shard(tmp_path / "a.jsonl.gz", [_line(i, "y" * 5000 + str(i)) for i in range(50)])
    data = (tmp_path / "a.jsonl.gz").read_bytes()
    (tmp_path / "a.jsonl.gz").write_bytes(data[: len(data) * 2 // 3])
    got = list(read_shards(tmp_path))
    assert 0 < len(got) < 50


def test_reads_the_phishpedia_layout(tmp_path):
    phish = tmp_path / "phish_sample_30k" / "PayPal+2020-08-19-10`12`17"
    phish.mkdir(parents=True)
    (phish / "info.txt").write_text("{'url': 'https://paypal-verify.example.top/login'}")
    (phish / "html.txt").write_text(phish_page("paypal"))
    benign = tmp_path / "benign_sample_30k" / "wikipedia.org"
    benign.mkdir(parents=True)
    (benign / "info.txt").write_text("https://www.wikipedia.org/")
    nohtml = tmp_path / "benign_sample_30k" / "example.org"
    nohtml.mkdir(parents=True)
    (nohtml / "info.txt").write_text("http://example.org/")
    broken = tmp_path / "benign_sample_30k" / "broken"
    broken.mkdir(parents=True)
    (broken / "info.txt").write_bytes(b"\xff\xfe no url here")
    got = sorted(read_bootstrap(tmp_path), key=lambda r: r.url)
    assert [(r.url, r.label, r.html is not None) for r in got] == [
        ("http://example.org/", 0, False),
        ("https://paypal-verify.example.top/login", 1, True),
        ("https://www.wikipedia.org/", 0, False),
    ]
    assert all(r.source == "bootstrap" and r.first_seen == 0 for r in got)


def test_a_redirected_away_link_is_scored_and_grouped_by_its_own_address():
    from verdyx_ml.url_features import extract

    r = UrlRecord(
        url="https://pp-secure-verify.top/a", final_url="https://www.paypal.com/signin",
        redirects=["https://pp-secure-verify.top/a", "https://bit-hop.click/x"], html=None,
        first_seen=T0, label=1, source="openphish", status="redirected_away", missed_by_feeds=None,
    )  # fmt: skip
    assert r.domain == "bit-hop.click"
    got = to_split([r]).X[0]
    want = extract("https://pp-secure-verify.top/a", "https://bit-hop.click/x", ["https://pp-secure-verify.top/a"], None).vector
    assert np.array_equal(got, want, equal_nan=True)
    brand = extract("https://pp-secure-verify.top/a", "https://www.paypal.com/signin", r.redirects, None).vector
    assert not np.array_equal(got, brand, equal_nan=True)

    one_hop = UrlRecord(
        url="https://pp-secure-verify.top/a", final_url="https://www.paypal.com/",
        redirects=["https://pp-secure-verify.top/a"], html=None, first_seen=T0, label=1,
        source="openphish", status="redirected_away", missed_by_feeds=None,
    )  # fmt: skip
    assert one_hop.domain == "pp-secure-verify.top"
    assert np.array_equal(to_split([one_hop]).X[0], extract("https://pp-secure-verify.top/a", None, [], None).vector, equal_nan=True)


def test_a_login_page_fetched_again_and_again_counts_once():
    records = [rec("https://www.b1.com/login", 0, d, html=login_page("b1") + f"<input value='nonce{d}x'>", reference_login=True) for d in range(24)]
    records += [rec(f"https://s{i}.org/", i % 2, i % 30) for i in range(200)]
    parts = time_group_split(records)
    logins = [r for p in parts for r in p if r.reference_login]
    assert len(logins) == 1
    assert logins[0].first_seen == T0 + 23 * DAY  # the newest fetch


def test_some_login_brands_calibrate_the_thresholds():
    records = [rec(f"https://www.b{i}.com/login", 0, 1, html=login_page(f"b{i}") + unique_text(i), reference_login=True) for i in range(80)]
    records += [rec(f"https://s{i}.org/", i % 2, i % 30) for i in range(200)]
    train, valid, calib, test = time_group_split(records)
    n = {name: sum(r.reference_login for r in p) for name, p in zip("train valid calib test".split(), (train, valid, calib, test))}
    assert n["calib"] > 0 and n["test"] > 0 and n["train"] > 0
    assert n["valid"] == 0


def test_copies_of_one_kit_with_different_tokens_share_a_page_hash():
    def kit(victim, token, ts):
        return (
            f'<html><form action="https://{victim}/collect?t={token}"><input type="hidden" name="csrf" value="{token}">'
            f"<p>Verify your account</p><!-- built {ts} --></form></html>"
        )

    a = rec("https://kit-a.top/", 1, 1, html=kit("kit-a.top", "9f8e7d6c5b4a3921", 1781234567))
    b = rec("https://kit-b.top/", 1, 30, html=kit("kit-b.top", "0a1b2c3d4e5f6071", 1789999999))
    assert a.page_hash == b.page_hash
    other = rec("https://kit-c.top/", 1, 30, html=kit("kit-c.top", "0a1b2c3d4e5f6071", 1789999999).replace("Verify your account", "Track your parcel"))
    assert other.page_hash != a.page_hash
