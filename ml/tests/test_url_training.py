"""Training the URL model: time split, quality gate, report and bundle."""

import json

import pytest

from conftest import URL_TRAIN_ARGS
from verdyx_ml import train_url
from verdyx_ml.bundle import META_FILE, read_meta
from verdyx_ml.url_features import URL_FEATURES


def test_trains_splits_by_time_and_writes_a_url_bundle(url_bundle):
    meta = read_meta(url_bundle, URL_FEATURES).raw
    assert meta["feature_set"] == "url"
    splits = meta["evaluation"]["splits"]
    ranges = [splits[p]["date_range"] for p in ("train", "valid", "calib", "test")]
    assert all(ranges)
    for earlier, later in zip(ranges, ranges[1:]):
        assert earlier[1] <= later[0]
    assert meta["evaluation"]["groups_in_train_and_test"] == 0
    for f in ("model.txt", "calibration.json", "bundle.json", "report.md"):
        assert (url_bundle / f).exists()


def test_gate_can_pass_on_easy_data(url_bundle):
    meta = json.loads((url_bundle / META_FILE).read_text())
    assert meta["quality_gate"]["passed"]
    assert meta["evaluation"]["test"]["auc"] >= 0.97


def test_gate_fails_when_too_few_benign_test_rows(url_data_dir, tmp_path):
    code = train_url.main(["--data-dir", str(url_data_dir), "--out-dir", str(tmp_path), *URL_TRAIN_ARGS])
    assert code == 2
    meta = json.loads((tmp_path / META_FILE).read_text())
    failed = [c["check"] for c in meta["quality_gate"]["checks"] if not c["passed"]]
    assert failed == ["benign test sites >= 5000"]
    assert (tmp_path / "model.txt").exists()


def test_report_has_missed_by_feeds_and_reference_login_sections(url_bundle):
    report = (url_bundle / "report.md").read_text()
    order = ["## Gate", "## Test", "## Missed by feeds", "## Real login pages", "## Address only", "## Data"]
    positions = [report.index(h) for h in order]
    assert positions == sorted(positions)
    ev = json.loads((url_bundle / META_FILE).read_text())["evaluation"]
    assert ev["test_missed_by_feeds"]["n"] > 0
    assert ev["reference_logins"]["n"] > 0
    assert set(ev["address_only"]) >= {"auc", "tpr", "fpr"}


def test_pe_bundle_dir_is_refused_as_url(trained_bundle):
    with pytest.raises(ValueError, match="feature set"):
        read_meta(trained_bundle, URL_FEATURES)


def test_no_data_is_a_clear_error(tmp_path):
    with pytest.raises(SystemExit, match="no records"):
        train_url.main(["--data-dir", str(tmp_path / "empty"), "--out-dir", str(tmp_path / "out")])


def test_gate_counts_distinct_benign_sites_not_rows(url_bundle):
    meta = json.loads((url_bundle / META_FILE).read_text())
    test = meta["evaluation"]["test"]
    assert 0 < test["benign_sites"] <= test["benign"]
    check = next(c for c in meta["quality_gate"]["checks"] if c["check"].startswith("benign test sites"))
    assert check["value"] == test["benign_sites"]
