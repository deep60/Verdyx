"""Confirmed reports of wrong verdicts as training examples."""

import gzip
import json
import math

import numpy as np
import pytest

from conftest import URL_TRAIN_ARGS
from verdyx_ml import feedback, train_url
from verdyx_ml.url_dataset import UrlRecord

DAY = 86_400


def _write(path, rows):
    with gzip.open(path, "wt") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return path


def _pe_row(i, featureset="pe:abc", vector=None, label=1):
    return {"id": f"r{i}", "label": label, "confirmed_at": 1_700_000_000 + i, "featureset": featureset,
            "vector": vector if vector is not None else [float(i), 0.5, 1.0]}


def test_holdout_takes_the_newest_fifth():
    dates = np.array([5, 1, 9, 3, 7, 2, 8, 4, 6, 10])
    mask = feedback.holdout_mask(dates)
    assert sorted(dates[mask].tolist()) == [9, 10]
    assert not feedback.holdout_mask(np.array([1, 2, 3, 4])).any()
    assert not feedback.holdout_mask(np.array([], dtype=np.int64)).any()


def test_null_in_a_vector_reads_back_as_nan(tmp_path):
    p = _write(tmp_path / "pe.jsonl.gz", [_pe_row(1, vector=[1.0, None, 3.0])])
    fb = feedback.read_pe_feedback(p, "pe:abc", 3)
    assert fb.X.dtype == np.float32 and fb.X.shape == (1, 3)
    assert math.isnan(fb.X[0, 1]) and fb.X[0, 2] == 3.0
    assert fb.y.tolist() == [1] and fb.confirmed_at.tolist() == [1_700_000_001]


def test_a_vector_from_another_featureset_is_skipped(tmp_path):
    rows = [_pe_row(1), _pe_row(2, featureset="pe:old"), _pe_row(3, vector=[1.0, 2.0])]
    fb = feedback.read_pe_feedback(_write(tmp_path / "pe.jsonl.gz", rows), "pe:abc", 3)
    assert len(fb.y) == 1
    assert fb.skipped_featureset == 2


def test_url_feedback_becomes_address_only_records(tmp_path):
    rows = [{"id": "u1", "label": 1, "confirmed_at": 1_700_000_000, "url": "http://a.example/x",
             "final_url": "http://b.example/login", "redirects": ["http://a.example/x", "http://b.example/login"]}]
    (r,) = feedback.read_url_feedback(_write(tmp_path / "url.jsonl.gz", rows))
    assert r.html is None and r.source == "feedback" and r.status == "ok"
    assert (r.url, r.final_url, r.label, r.first_seen) == ("http://a.example/x", "http://b.example/login", 1, 1_700_000_000)
    assert r.redirects == ["http://a.example/x", "http://b.example/login"]
    assert r.missed_by_feeds is None


def _rec(url, label=1):
    return UrlRecord(url=url, final_url=None, redirects=[], html=None, first_seen=1, label=label,
                     source="feedback", status="ok", missed_by_feeds=None)


def test_feedback_on_a_test_domain_is_dropped():
    recs = [_rec("http://login.held.com/a"), _rec("http://free.com/b")]
    kept, dropped = feedback.drop_held_domains(recs, {"held.com"})
    assert [r.url for r in kept] == ["http://free.com/b"] and dropped == 1


def test_past_mistakes_counts_per_label():
    y = np.array([1, 1, 0, 0, 0])
    flagged = np.array([True, False, False, True, False])
    assert feedback.past_mistakes(y, flagged) == {
        "malicious": {"right": 1, "total": 2},
        "safe": {"right": 2, "total": 3},
    }


def test_stacked_reads_rows_across_the_join():
    a = np.arange(12, dtype=np.float32).reshape(4, 3)
    b = np.arange(100, 106, dtype=np.float32).reshape(2, 3)
    s = feedback.Stacked(a, b)
    assert len(s) == 6
    assert s[0].tolist() == [0, 1, 2] and s[5].tolist() == [103, 104, 105]
    assert s[3:5].tolist() == [[9, 10, 11], [100, 101, 102]]


def test_train_url_with_feedback_reports_past_mistakes(url_data_dir, tmp_path):
    rows = [{"id": f"f{i}", "label": i % 2, "confirmed_at": 1_700_000_000 + i * DAY,
             "url": f"http://feedback-{i}.example/path", "final_url": None, "redirects": []} for i in range(10)]
    fb_path = _write(tmp_path / "url.jsonl.gz", rows)
    out = tmp_path / "bundle"
    train_url.main(["--data-dir", str(url_data_dir), "--out-dir", str(out), "--min-test-benign", "50",
                    "--feedback", str(fb_path), *URL_TRAIN_ARGS])
    meta = json.loads((out / "bundle.json").read_text())
    fb = meta["feedback"]
    assert fb["read"] == 10 and fb["held_out"] == 2 and fb["weight"] == 5.0
    assert fb["trained"] == 8 - fb["dropped_for_domain"]
    pm = fb["past_mistakes"]
    assert pm["malicious"]["total"] + pm["safe"]["total"] == 2
    report = (out / "report.md").read_text()
    assert "## Past mistakes" in report


def test_train_url_without_feedback_has_no_feedback_section(url_bundle):
    meta = json.loads((url_bundle / "bundle.json").read_text())
    assert "feedback" not in meta
    assert "## Past mistakes" not in (url_bundle / "report.md").read_text()


def test_featureset_id_names_the_version_and_the_layout():
    from verdyx_ml.featureset import featureset_id, layout_hash
    from verdyx_ml.pe_features import PE_FEATURES

    assert featureset_id(PE_FEATURES) == f"{PE_FEATURES.version}:{layout_hash(PE_FEATURES)}"


def test_train_pe_with_feedback_reports_past_mistakes(ember_dir, tmp_path):
    from verdyx_ml import train_pe
    from verdyx_ml.featureset import featureset_id
    from verdyx_ml.pe_features import PE_FEATURES

    rng = np.random.default_rng(3)
    fs, dim = featureset_id(PE_FEATURES), PE_FEATURES.dim
    rows = [_pe_row(i, featureset=fs, vector=rng.random(dim).tolist(), label=i % 2) for i in range(10)]
    rows += [_pe_row(20, featureset="pe:old", vector=[0.0] * dim)]
    out = tmp_path / "bundle"
    train_pe.main([
        "--data-dir", str(ember_dir), "--out-dir", str(out), "--feedback", str(_write(tmp_path / "pe.jsonl.gz", rows)),
        "--max-rounds", "30", "--early-stopping", "10", "--num-leaves", "8", "--min-data-in-leaf", "5", "--workers", "2",
        "--min-test-auc", "0.5", "--min-test-tpr-at-malicious-threshold", "0.0",
        "--max-test-fpr-at-malicious-threshold", "1.0", "--max-test-ece", "1.0",
    ])
    fb = json.loads((out / "bundle.json").read_text())["feedback"]
    assert (fb["read"], fb["trained"], fb["held_out"], fb["skipped_featureset"]) == (10, 8, 2, 1)
    assert fb["past_mistakes"]["malicious"]["total"] + fb["past_mistakes"]["safe"]["total"] == 2
    assert "## Past mistakes" in (out / "report.md").read_text()
