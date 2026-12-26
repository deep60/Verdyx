"""The malware family model: which known family a flagged Windows program is.

A second LightGBM model on the same EMBER2024 features as the PE model,
trained only on malicious files that EMBER labels with a family. It picks one
of the most common families, or "other". It never decides whether a file is
malicious; the service only asks it about files the PE model flagged.

A wrong family name sends an analyst down the wrong playbook, so the model
names a family only when it is confident: the top choice's probability is
calibrated (isotonic, "how often was the top choice right") and a name is shown
only above a threshold where at least 90% of the names shown on the
calibration weeks were right. Families the model has never seen should come
out as "other" or below the threshold; the report says how often they don't.

Trained by `train_pe --families`, or on its own into an existing bundle
(reusing the cached features):

    python -m verdyx_ml.family --data-dir ~/ember2024 --bundle-dir ./bundle

Writes into the bundle:

    family-model.txt  LightGBM multiclass model
    family.json       classes, threshold, calibration, evaluation, quality gate
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import numpy as np

from . import dataset
from .bundle import REPORT_FILE, feature_layout_hash
from .calibration import IsotonicCalibrator, fit_isotonic
from .pe_features import CATEGORICAL_FEATURES

FAMILY_FORMAT = 1
FAMILY_MODEL_FILE = "family-model.txt"
FAMILY_META_FILE = "family.json"
OTHER = "other"
REPORT_HEADING = "## Malware families"

DEFAULT_FAMILY_GATE = {
    "min_family_test_precision": 0.90,
    "min_family_test_coverage": 0.50,
}

# Validation and calibration rows beyond this are sampled (by sha256), so a
# full EMBER run doesn't hold every malicious file in memory at once.
MAX_EVAL_ROWS = 200_000

# "other" holds every long-tail family, so it keeps this many times the rows
# of a named family: too few and the model names unseen families instead.
OTHER_CAP_FACTOR = 10

# The ML service runs in a 1 GB container beside the PE model. A multiclass
# model has one tree per class per round, and loading one takes a few times
# its file size, so a bigger model is refused rather than risk taking PE
# scoring down with it.
MAX_MODEL_BYTES = 100 * 1024 * 1024


@dataclass
class FamilyOptions:
    classes: int = 100
    min_count: int = 50
    max_per_class: int = 5000
    min_precision: float = 0.90
    gate: dict = field(default_factory=lambda: dict(DEFAULT_FAMILY_GATE))
    max_rounds: int = 150
    early_stopping: int = 30
    min_data_in_leaf: int | None = None
    version: str | None = None


def add_arguments(p: argparse.ArgumentParser) -> None:
    """The family flags, shared by train_pe and this module's own command."""
    p.add_argument("--family-classes", type=int, default=100, help="families with a class of their own (default 100)")
    p.add_argument("--family-min-count", type=int, default=50, help="training files a family needs for a class (default 50)")
    p.add_argument("--family-max-per-class", type=int, default=5000, help="training files kept per class (default 5000)")
    p.add_argument("--family-min-precision", type=float, default=0.90,
                   help="share of shown names that must be right on the calibration weeks (default 0.90)")
    p.add_argument("--family-max-rounds", type=int, default=150,
                   help="boosting rounds; each adds one tree per class (default 150)")
    for k, v in DEFAULT_FAMILY_GATE.items():
        p.add_argument("--" + k.replace("_", "-"), dest=k, type=float, help=f"family quality gate (default {v})")


def options_from_args(args: argparse.Namespace, version: str | None = None) -> FamilyOptions:
    gate = {k: (getattr(args, k) if getattr(args, k, None) is not None else v) for k, v in DEFAULT_FAMILY_GATE.items()}
    return FamilyOptions(
        classes=args.family_classes, min_count=args.family_min_count, max_per_class=args.family_max_per_class,
        min_precision=args.family_min_precision, gate=gate, max_rounds=args.family_max_rounds,
        min_data_in_leaf=getattr(args, "min_data_in_leaf", None), version=version,
    )


# ── Training ──────────────────────────────────────────────────────────────────


def _hash_order(sha: np.ndarray) -> np.ndarray:
    """A fixed pseudo-random order, by each file's sha256."""
    keys = np.array([int(s[:8], 16) if s else 0 for s in sha], dtype=np.int64)
    return np.argsort(keys, kind="stable")


def _cap(idx: np.ndarray, labels: np.ndarray, sha: np.ndarray, per_class: int, other: int) -> np.ndarray:
    """At most `per_class` rows of each label (`OTHER_CAP_FACTOR` times that
    for `other`), chosen by sha256; time order kept."""
    keep = []
    for c in np.unique(labels):
        rows = idx[labels == c]
        limit = per_class * OTHER_CAP_FACTOR if c == other else per_class
        if len(rows) > limit:
            rows = rows[_hash_order(sha[rows])[:limit]]
        keep.append(rows)
    return np.sort(np.concatenate(keep)) if keep else idx[:0]


def _sample(idx: np.ndarray, sha: np.ndarray, limit: int) -> np.ndarray:
    if len(idx) <= limit:
        return idx
    return np.sort(idx[_hash_order(sha[idx])[:limit]])


def _labels(families: np.ndarray, classes: list[str]) -> np.ndarray:
    index = {f: i for i, f in enumerate(classes[:-1])}
    other = len(classes) - 1
    return np.array([index.get(str(f), other) for f in families], dtype=np.int32)


def _predict(booster, X, idx: np.ndarray, chunk: int = 50_000) -> np.ndarray:
    n_class = booster.num_model_per_iteration()
    if len(idx) == 0:
        return np.zeros((0, n_class))
    return np.concatenate([booster.predict(X[idx[s : s + chunk]]) for s in range(0, len(idx), chunk)])


def _confidence_calibrator(conf: np.ndarray, correct: np.ndarray) -> IsotonicCalibrator:
    """Calibrated chance that the top choice is right, from its probability."""
    if len(conf) and len(np.unique(correct)) == 2:
        return fit_isotonic(conf, correct.astype(np.int8))
    rate = float(correct.mean()) if len(correct) else 0.0
    return IsotonicCalibrator((0.0, 1.0), (rate, rate))


def choose_threshold(calibrated: np.ndarray, correct: np.ndarray, min_precision: float) -> float:
    """The lowest confidence at which the names shown are right often enough.

    Lowest, so the most files get a name. 1.01 (never shown) if no cut-off
    reaches the precision."""
    if len(calibrated) == 0:
        return 1.01
    order = np.argsort(-calibrated, kind="stable")
    cal, ok = calibrated[order], correct[order].astype(np.float64)
    precision = np.cumsum(ok) / np.arange(1, len(ok) + 1)
    # A cut-off can only fall between distinct values: the last row of each run.
    last = np.r_[cal[1:] != cal[:-1], True]
    good = last & (precision >= min_precision)
    if not good.any():
        return 1.01
    return float(cal[np.where(good)[0][-1]])


def _rate(num: int, den: int) -> float | None:
    return num / den if den else None


def evaluate(top: np.ndarray, cal: np.ndarray, truth: np.ndarray, families: np.ndarray,
             classes: list[str], threshold: float) -> dict[str, Any]:
    other = len(classes) - 1
    named = (top != other) & (cal >= threshold)
    correct = top == truth
    known = truth != other
    out: dict[str, Any] = {
        "rows": int(len(truth)),
        "named": int(named.sum()),
        "precision": _rate(int((named & correct).sum()), int(named.sum())),
        "coverage": _rate(int((named & correct & known).sum()), int(known.sum())),
        "unseen": int((~known).sum()),
        "unseen_named": _rate(int((named & ~known).sum()), int((~known).sum())),
    }
    rows = []
    for c in range(other):
        is_c = truth == c
        as_c = named & (top == c)
        if not is_c.any() and not as_c.any():
            continue
        rows.append({
            "family": classes[c],
            "count": int(is_c.sum()),
            "precision": _rate(int((as_c & is_c).sum()), int(as_c.sum())),
            "recall": _rate(int((as_c & is_c).sum()), int(is_c.sum())),
        })
    rows.sort(key=lambda r: (-r["count"], r["family"]))
    out["per_family"] = rows[:30]
    # The unseen families most often given a (wrong) name.
    wrong = families[named & ~known]
    names, counts = np.unique(wrong, return_counts=True) if len(wrong) else (np.array([]), np.array([]))
    out["unseen_named_top"] = [
        {"family": str(names[i]), "named": int(counts[i])} for i in np.argsort(-counts)[:10]
    ]
    return out


def quality_gate(test: dict, gate: dict) -> dict:
    p, c = test.get("precision"), test.get("coverage")
    checks = [
        {"check": f"share of shown names that are right >= {gate['min_family_test_precision']}", "value": p,
         "passed": p is not None and p >= gate["min_family_test_precision"]},
        {"check": f"share of known-family files named correctly >= {gate['min_family_test_coverage']}", "value": c,
         "passed": c is not None and c >= gate["min_family_test_coverage"]},
    ]
    return {"passed": all(x["passed"] for x in checks), "checks": checks, "limits": gate}


def train_families(
    tr: dataset.Split,
    te: dataset.Split,
    out_dir: Path,
    opts: FamilyOptions,
    valid_frac: float,
    calib_frac: float,
    workers: int | None,
    log: Callable[[str], None] = print,
) -> dict | None:
    """Train, calibrate, evaluate and write the family model. None if there
    aren't at least two families with enough files to learn."""
    import lightgbm as lgb

    from .train_pe import time_split

    remove(out_dir)  # never leave an older family model beside a new bundle
    fit_end, valid_end = time_split(len(tr), valid_frac, calib_frac)
    labelled = (tr.y == 1) & (tr.family != "")
    fit_all = np.where(labelled[:fit_end])[0]
    valid_idx = fit_end + np.where(labelled[fit_end:valid_end])[0]
    calib_idx = valid_end + np.where(labelled[valid_end:])[0]

    names, counts = np.unique(tr.family[fit_all], return_counts=True)
    eligible = [(int(c), str(n)) for n, c in zip(names, counts) if c >= opts.min_count]
    eligible.sort(key=lambda t: (-t[0], t[1]))
    chosen = sorted(n for _, n in eligible[: opts.classes])
    if len(chosen) < 2:
        log(f"  families: only {len(chosen)} with at least {opts.min_count} training files; no family model")
        return None
    if not len(valid_idx) or not len(calib_idx):
        log("  families: no labelled files in the validation or calibration weeks; no family model")
        return None
    classes = chosen + [OTHER]

    fit_idx = _cap(fit_all, _labels(tr.family[fit_all], classes), tr.sha256, opts.max_per_class, len(classes) - 1)
    valid_idx = _sample(valid_idx, tr.sha256, MAX_EVAL_ROWS)
    calib_idx = _sample(calib_idx, tr.sha256, MAX_EVAL_ROWS)
    log(f"  families: {len(chosen)} classes + other; {len(fit_idx):,} training files, "
        f"{len(valid_idx):,} validation, {len(calib_idx):,} calibration")

    params = {
        "objective": "multiclass",
        "num_class": len(classes),
        "metric": "multi_logloss",
        "learning_rate": 0.1,
        "num_leaves": 31,
        "min_data_in_leaf": opts.min_data_in_leaf or 20,
        "feature_fraction": 0.5,
        "bagging_fraction": 0.8,
        "bagging_freq": 1,
        "lambda_l2": 1.0,
        "max_bin": 255,
        "seed": 7,
        "deterministic": True,
        "verbose": -1,
        "num_threads": workers or 0,
    }
    started = time.time()
    dtrain = lgb.Dataset(tr.X[fit_idx], label=_labels(tr.family[fit_idx], classes),
                         categorical_feature=CATEGORICAL_FEATURES, free_raw_data=True)
    dvalid = lgb.Dataset(tr.X[valid_idx], label=_labels(tr.family[valid_idx], classes), reference=dtrain,
                         categorical_feature=CATEGORICAL_FEATURES)
    booster = lgb.train(
        params, dtrain, num_boost_round=opts.max_rounds, valid_sets=[dvalid], valid_names=["valid"],
        callbacks=[lgb.early_stopping(opts.early_stopping, verbose=False), lgb.log_evaluation(50)],
    )
    if booster.best_iteration:
        booster = lgb.Booster(model_str=booster.model_to_string(num_iteration=booster.best_iteration))
    seconds = time.time() - started

    other = len(classes) - 1
    P = _predict(booster, tr.X, calib_idx)
    top, conf = P.argmax(axis=1), P.max(axis=1)
    truth = _labels(tr.family[calib_idx], classes)
    shown = top != other
    calibrator = _confidence_calibrator(conf[shown], top[shown] == truth[shown])
    cal = calibrator(conf)
    threshold = choose_threshold(cal[shown], (top == truth)[shown], opts.min_precision)
    calib_eval = evaluate(top, cal, truth, tr.family[calib_idx], classes, threshold)

    te_idx = np.where((te.y == 1) & (te.family != ""))[0]
    Pt = _predict(booster, te.X, te_idx)
    top_t = Pt.argmax(axis=1) if len(te_idx) else np.zeros(0, dtype=np.int64)
    cal_t = calibrator(Pt.max(axis=1)) if len(te_idx) else np.zeros(0)
    test_eval = evaluate(top_t, cal_t, _labels(te.family[te_idx], classes), te.family[te_idx], classes, threshold)
    gate = quality_gate(test_eval, opts.gate)

    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / FAMILY_MODEL_FILE
    booster.save_model(str(model_path))
    meta = {
        "format": FAMILY_FORMAT,
        "model_version": opts.version or datetime.now(timezone.utc).strftime("family-%Y%m%d-%H%M"),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "classes": classes,
        "threshold": threshold,
        "min_precision": opts.min_precision,
        "calibration": calibrator.to_json(),
        "feature_layout": feature_layout_hash(),
        "evaluation": {"calib": calib_eval, "test": test_eval},
        "quality_gate": gate,
        "training": {
            "params": params,
            "num_trees": booster.num_trees(),
            "seconds": seconds,
            "model_bytes": model_path.stat().st_size,
            "rows": int(len(fit_idx)),
        },
    }
    (out_dir / FAMILY_META_FILE).write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    log(f"  families: threshold {threshold:.3f}; on the test weeks {_pct(test_eval['precision'])} of names right, "
        f"{_pct(test_eval['coverage'])} of known-family files named (gate {'passed' if gate['passed'] else 'FAILED'})")
    return meta


def remove(bundle_dir: Path) -> None:
    """Delete a bundle's family model, if it has one."""
    for name in (FAMILY_MODEL_FILE, FAMILY_META_FILE):
        (bundle_dir / name).unlink(missing_ok=True)


# ── Serving ───────────────────────────────────────────────────────────────────


class FamilyModel:
    """A loaded family model. Asked only about files the PE model flagged."""

    def __init__(self, bundle_dir: Path):
        import lightgbm as lgb

        size = (bundle_dir / FAMILY_MODEL_FILE).stat().st_size
        if size > MAX_MODEL_BYTES:
            raise ValueError(f"family model is {size / 1e6:.0f} MB, larger than {MAX_MODEL_BYTES / 1e6:.0f} MB "
                             "(retrain with fewer --family-max-rounds or --family-classes)")
        meta = json.loads((bundle_dir / FAMILY_META_FILE).read_text())
        if meta.get("format") != FAMILY_FORMAT:
            raise ValueError(f"family model format {meta.get('format')} is not {FAMILY_FORMAT}")
        if meta.get("feature_layout") != feature_layout_hash():
            raise ValueError("family model feature layout does not match this extractor")
        self.meta = meta
        self.classes: list[str] = list(meta["classes"])
        if len(self.classes) < 3 or self.classes[-1] != OTHER:
            raise ValueError("family model classes must be two or more families, then \"other\"")
        self.threshold = float(meta["threshold"])
        self.calibrate = IsotonicCalibrator.from_json(meta["calibration"])
        self.booster = lgb.Booster(model_file=str(bundle_dir / FAMILY_MODEL_FILE))
        if self.booster.num_model_per_iteration() != len(self.classes):
            raise ValueError("family model and family.json disagree on the number of classes")

    @property
    def version(self) -> str:
        return self.meta["model_version"]

    @property
    def quality_gate_passed(self) -> bool:
        return bool(self.meta.get("quality_gate", {}).get("passed"))

    def guess(self, x: np.ndarray) -> dict[str, Any] | None:
        """The likely family of one feature row, or None when not confident."""
        p = self.booster.predict(x.reshape(1, -1))[0]
        top = int(np.argmax(p))
        if top == len(self.classes) - 1:
            return None
        confidence = float(self.calibrate(float(p[top])))
        if confidence < self.threshold:
            return None
        return {
            "name": self.classes[top],
            "probability": round(confidence, 4),
            "quality_gate_passed": self.quality_gate_passed,
            "model_version": self.version,
        }

    def status(self) -> dict[str, Any]:
        test = self.meta.get("evaluation", {}).get("test", {})
        return {
            "loaded": True,
            "model_version": self.version,
            "quality_gate_passed": self.quality_gate_passed,
            "families": len(self.classes) - 1,
            "test_precision": test.get("precision"),
            "test_coverage": test.get("coverage"),
        }


def load_family(bundle_dir: Path) -> tuple[FamilyModel | None, str | None]:
    """The bundle's family model, or why there is none. Never raises: a bad
    family model must not stop the PE model from serving."""
    if not (bundle_dir / FAMILY_MODEL_FILE).exists():
        return None, "no family model in this bundle"
    try:
        return FamilyModel(bundle_dir), None
    except Exception as e:
        import logging

        logging.getLogger("verdyx_ml").exception("failed to load the family model")
        return None, f"family model in {bundle_dir} is unusable: {e}"


# ── Report ────────────────────────────────────────────────────────────────────


def _pct(v) -> str:
    return "n/a" if v is None else f"{100 * v:.1f}%"


def report_lines(meta: dict) -> list[str]:
    test, gate = meta["evaluation"]["test"], meta["quality_gate"]
    lines = [
        REPORT_HEADING,
        "",
        f"Family model {meta['model_version']}: {len(meta['classes']) - 1} families plus \"other\". "
        f"Quality gate: **{'PASSED' if gate['passed'] else 'FAILED'}**"
        + ("" if gate["passed"] else " (family names are not shown)"),
        "",
        f"A family is named only when the model's calibrated confidence is at least {meta['threshold']:.3f}, "
        f"set so that {_pct(meta['min_precision'])} of the names shown on the calibration weeks were right.",
        "",
        f"- Malicious test files with a family: {test['rows']:,}; given a name: {test['named']:,}",
        f"- Names that were right: {_pct(test['precision'])}",
        f"- Files of a known family named correctly: {_pct(test['coverage'])}",
        f"- Files of a family the model never saw ({test['unseen']:,}) that were given a name anyway: {_pct(test['unseen_named'])}",
        "",
        "| Family | Test files | Names right | Found |",
        "|---|---:|---:|---:|",
    ]
    for r in test["per_family"]:
        lines.append(f"| {r['family']} | {r['count']:,} | {_pct(r['precision'])} | {_pct(r['recall'])} |")
    if test.get("unseen_named_top"):
        lines += ["", "Unseen families most often given a name: "
                  + ", ".join(f"{r['family']} ({r['named']})" for r in test["unseen_named_top"])]
    lines += [""]
    for c in gate["checks"]:
        v = c["value"]
        lines.append(f"- {'PASS' if c['passed'] else 'FAIL'}: {c['check']} (got {v if v is None else round(v, 4)})")
    t = meta["training"]
    lines += ["", f"Trees: {t['num_trees']}. Model file: {t['model_bytes'] / 1e6:.1f} MB. "
              f"Trained in {t['seconds'] / 60:.1f} min on {t['rows']:,} files.", ""]
    return lines


def append_report(bundle_dir: Path, meta: dict) -> None:
    """Add the family section to report.md, replacing an earlier one."""
    path = bundle_dir / REPORT_FILE
    text = path.read_text() if path.exists() else ""
    cut = text.find("\n" + REPORT_HEADING)
    if text.startswith(REPORT_HEADING):
        cut = 0
    if cut >= 0:
        text = text[:cut]
    path.write_text(text.rstrip("\n") + "\n\n" + "\n".join(report_lines(meta)))


# ── Command ───────────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> int:
    from .train_pe import _log

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--data-dir", required=True, help="where the EMBER2024 .jsonl files are")
    p.add_argument("--bundle-dir", required=True, help="the PE model bundle to add the family model to")
    p.add_argument("--cache-dir", help="vectorized features (default: <data-dir>/verdyx_cache)")
    p.add_argument("--file-types", default=",".join(dataset.PE_FILE_TYPES))
    p.add_argument("--train-sample", type=float, default=1.0, help="must match the cached run to reuse it")
    p.add_argument("--test-sample", type=float, default=1.0)
    p.add_argument("--valid-frac", type=float, default=0.08)
    p.add_argument("--calib-frac", type=float, default=0.12)
    p.add_argument("--min-data-in-leaf", type=int)
    p.add_argument("--workers", type=int)
    p.add_argument("--version", help="family model version label (default: family-YYYYMMDD-HHMM)")
    add_arguments(p)
    args = p.parse_args(argv)

    data_dir, bundle_dir = Path(args.data_dir).expanduser(), Path(args.bundle_dir).expanduser()
    cache = Path(args.cache_dir).expanduser() if args.cache_dir else data_dir / "verdyx_cache"
    file_types = tuple(args.file_types.split(","))
    tr = dataset.build(dataset.find_files(data_dir, "train", file_types), cache / "train",
                       fraction=args.train_sample, file_types=(), workers=args.workers, log=_log)
    te = dataset.build(dataset.find_files(data_dir, "test", file_types), cache / "test",
                       fraction=args.test_sample, file_types=(), workers=args.workers, log=_log)
    meta = train_families(tr, te, bundle_dir, options_from_args(args, args.version),
                          args.valid_frac, args.calib_frac, args.workers, _log)
    if meta is None:
        return 1
    append_report(bundle_dir, meta)
    return 0 if meta["quality_gate"]["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
