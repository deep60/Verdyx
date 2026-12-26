"""The malware family model: training on miniature EMBER-format data, then serving."""

import json
import random
import shutil
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import build_pe, sample_pe

FAMILY_SECTIONS = {
    "emotet": b".emot",
    "qakbot": b".qakb",
    "agenttesla": b".agte",
    "rarefam": b".rare",
    "newfam": b".newf",
    **{f"small{i}": f".sm{i}".encode() for i in range(8)},
}

LOOSE_GATE = [
    "--min-test-auc", "0.5", "--min-test-tpr-at-malicious-threshold", "0.0",
    "--max-test-fpr-at-malicious-threshold", "1.0", "--max-test-ece", "1.0",
]
SMALL = ["--max-rounds", "60", "--early-stopping", "20", "--num-leaves", "8", "--min-data-in-leaf", "5", "--workers", "2"]


def family_pe(family: str, rng: random.Random) -> bytes:
    """A packed-looking program whose section name gives away its family."""
    body = bytes(rng.getrandbits(8) for _ in range(rng.randint(1500, 3000)))
    return build_pe(FAMILY_SECTIONS[family], body)


@pytest.fixture(scope="session")
def family_ember_dir(tmp_path_factory) -> Path:
    from verdyx_ml.pe_features import extractor

    out = tmp_path_factory.mktemp("family-ember")
    rng = random.Random(4321)
    ext = extractor()
    start = datetime(2024, 1, 1, tzinfo=timezone.utc)

    def records(n: int, week0: int, weeks: int, families: list[str]):
        rows = []
        for i in range(n):
            mal = rng.random() < 0.5
            family = rng.choice(families) if mal else ""
            raw = ext.raw_features(family_pe(family, rng) if mal else sample_pe(False, rng))
            when = start + timedelta(weeks=week0 + i * weeks // n, hours=rng.randint(0, 100))
            raw.update({"label": int(mal), "first_submission_date": when.strftime("%Y-%m-%d %H:%M:%S"),
                        "family": family, "file_type": "Win32"})
            rows.append(raw)
        return rows

    common = ["emotet", "qakbot", "agenttesla"]
    # Many small families, each too rare for a class of its own: "other".
    small = [f"small{i}" for i in range(8)]
    train = records(900, 0, 10, common * 3 + small)
    train += [r for r in records(12, 0, 10, ["rarefam"]) if r["label"] == 1]
    train.sort(key=lambda r: r["first_submission_date"])
    # A family that only appears in the test weeks, about 1 in 12.
    test = records(300, 10, 3, common * 3 + small[:2] + ["newfam"])

    for name, rows in [("2024-01-01_2024-03-10_Win32_train.jsonl", train), ("2024-03-11_2024-03-31_Win32_test.jsonl", test)]:
        with open(out / name, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
    return out


@pytest.fixture(scope="session")
def family_bundle(family_ember_dir, tmp_path_factory) -> Path:
    from verdyx_ml import train_pe

    out = tmp_path_factory.mktemp("family-bundle")
    code = train_pe.main([
        "--data-dir", str(family_ember_dir), "--out-dir", str(out), "--version", "pe-fam",
        "--families", "--family-min-count", "40", *SMALL, *LOOSE_GATE,
    ])
    assert code == 0
    return out


def _meta(bundle: Path) -> dict:
    return json.loads((bundle / "family.json").read_text())


def test_train_pe_with_families_writes_the_family_model(family_bundle):
    assert (family_bundle / "family-model.txt").exists()
    meta = _meta(family_bundle)
    assert meta["format"] == 1
    assert meta["classes"] == ["agenttesla", "emotet", "qakbot", "other"]
    assert "rarefam" not in meta["classes"]
    assert 0 < meta["threshold"] <= 1
    test = meta["evaluation"]["test"]
    assert test["precision"] >= 0.9
    assert test["coverage"] >= 0.5
    assert meta["quality_gate"]["passed"] is True
    report = (family_bundle / "report.md").read_text()
    assert "## Malware families" in report and "emotet" in report


def test_unseen_families_count_as_other(family_bundle):
    test = _meta(family_bundle)["evaluation"]["test"]
    assert "newfam" not in {r["family"] for r in test["per_family"]}
    assert 0.0 <= test["unseen_named"] <= 1.0
    assert test["unseen"] > 0


def test_family_gate_can_fail(family_ember_dir, family_bundle, tmp_path):
    from verdyx_ml import family

    bundle = tmp_path / "b"
    shutil.copytree(family_bundle, bundle)
    (bundle / "family-model.txt").unlink()
    code = family.main([
        "--data-dir", str(family_ember_dir), "--bundle-dir", str(bundle), "--cache-dir", str(family_ember_dir / "verdyx_cache"),
        "--family-min-count", "40", "--workers", "2", "--min-data-in-leaf", "5",
        "--min-family-test-precision", "1.01",
    ])
    assert code == 2
    assert (bundle / "family-model.txt").exists()
    assert _meta(bundle)["quality_gate"]["passed"] is False


def test_too_few_families_writes_nothing(family_ember_dir, tmp_path):
    from verdyx_ml import train_pe

    out = tmp_path / "b"
    code = train_pe.main([
        "--data-dir", str(family_ember_dir), "--out-dir", str(out), "--cache-dir", str(tmp_path / "c"),
        "--families", "--family-min-count", "100000", *SMALL, *LOOSE_GATE,
    ])
    assert code == 0
    assert (out / "model.txt").exists()
    assert not (out / "family-model.txt").exists()
    assert not (out / "family.json").exists()


def test_threshold_is_the_lowest_that_keeps_names_right_often_enough():
    import numpy as np

    from verdyx_ml.family import choose_threshold

    cal = np.array([0.9, 0.8, 0.7, 0.6])
    ok = np.array([1, 1, 0, 1])
    assert choose_threshold(cal, ok, 0.75) == 0.6  # 3 of 4 right
    assert choose_threshold(cal, ok, 0.9) == 0.8  # 2 of 2 right; 0.7 would make it 2 of 3
    assert choose_threshold(np.array([0.5, 0.5]), np.array([1, 0]), 0.9) == 1.01  # a tie can't be split
    assert choose_threshold(np.array([]), np.array([]), 0.9) == 1.01


# ── Serving ──────────────────────────────────────────────────────────────────


@pytest.fixture()
def serve():
    from verdyx_ml.server import make_server

    servers = []

    def start(bundle_dir):
        srv = make_server("127.0.0.1", 0, bundle_dir)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()


def _score(url, data):
    req = urllib.request.Request(url + "/v1/pe/score", data=data, method="POST",
                                 headers={"Content-Type": "application/octet-stream"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _health(url):
    with urllib.request.urlopen(url + "/health") as r:
        return json.loads(r.read())


def test_service_names_the_family_of_a_flagged_file(serve, family_bundle):
    url = serve(family_bundle)
    rng = random.Random(77)
    status, body = _score(url, family_pe("emotet", rng))
    assert status == 200 and body["verdict"] in ("malicious", "suspicious")
    assert body["family"]["name"] == "emotet"
    assert 0 < body["family"]["probability"] <= 1
    assert body["family"]["quality_gate_passed"] is True
    assert body["family"]["model_version"] == "pe-fam-families"

    status, clean = _score(url, sample_pe(False, rng))
    assert status == 200 and clean["verdict"] == "benign"
    assert "family" in clean and clean["family"] is None

    fam = _health(url)["pe_model"]["family"]
    assert fam["loaded"] is True and fam["families"] == 3 and fam["quality_gate_passed"] is True


def test_service_without_a_family_model_omits_the_field(serve, trained_bundle):
    url = serve(trained_bundle)
    status, body = _score(url, sample_pe(True, random.Random(3)))
    assert status == 200 and "family" not in body
    assert _health(url)["pe_model"]["family"] == {"loaded": False, "reason": "no family model in this bundle"}


def test_a_family_model_with_another_layout_is_refused(serve, family_bundle, tmp_path):
    bad = tmp_path / "bad"
    shutil.copytree(family_bundle, bad)
    meta = json.loads((bad / "family.json").read_text())
    meta["feature_layout"] = "0" * 16
    (bad / "family.json").write_text(json.dumps(meta))
    url = serve(bad)
    status, body = _score(url, family_pe("qakbot", random.Random(4)))
    assert status == 200 and "family" not in body
    fam = _health(url)["pe_model"]["family"]
    assert fam["loaded"] is False and "feature layout" in fam["reason"]


def test_family_errors_do_not_break_scoring(serve, family_bundle, monkeypatch):
    from verdyx_ml import family

    def broken(self, x):
        raise RuntimeError("boom")

    monkeypatch.setattr(family.FamilyModel, "guess", broken)
    status, body = _score(serve(family_bundle), family_pe("emotet", random.Random(5)))
    assert status == 200 and body["verdict"] in ("malicious", "suspicious") and body["family"] is None


# ── Review fixes ─────────────────────────────────────────────────────────────


def test_an_oversized_family_model_is_refused(serve, family_bundle, monkeypatch):
    from verdyx_ml import family

    monkeypatch.setattr(family, "MAX_MODEL_BYTES", 1000)
    url = serve(family_bundle)
    status, body = _score(url, family_pe("emotet", random.Random(8)))
    assert status == 200 and "family" not in body
    fam = _health(url)["pe_model"]["family"]
    assert fam["loaded"] is False and "larger than" in fam["reason"]


def test_retraining_without_families_removes_the_old_family_model(family_ember_dir, family_bundle, tmp_path):
    from verdyx_ml import train_pe

    out = tmp_path / "b"
    shutil.copytree(family_bundle, out)
    code = train_pe.main([
        "--data-dir", str(family_ember_dir), "--out-dir", str(out), "--cache-dir", str(tmp_path / "c"),
        *SMALL, *LOOSE_GATE,
    ])
    assert code == 0
    assert not (out / "family-model.txt").exists() and not (out / "family.json").exists()


def test_other_keeps_more_training_rows_than_a_family():
    import numpy as np

    from verdyx_ml.family import OTHER_CAP_FACTOR, _cap

    idx = np.arange(300)
    labels = np.array([0] * 100 + [1] * 200)  # 1 is "other" when there are 2 classes
    sha = np.array([f"{i:08x}" for i in range(300)])
    kept = _cap(idx, labels, sha, per_class=10, other=1)
    assert (labels[kept] == 0).sum() == 10
    assert (labels[kept] == 1).sum() == min(200, 10 * OTHER_CAP_FACTOR)
