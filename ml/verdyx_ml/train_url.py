"""Train, calibrate and evaluate the URL model on collected pages.

    python -m verdyx_ml.train_url --data-dir ~/verdyx-url-data --out-dir ./url-bundle \\
        [--bootstrap ~/phishpedia]

1. Read the collector's shards (and, if given, the Phishpedia bootstrap),
   and drop exact duplicates.
2. Split by time, oldest first, so no registered domain and no page appears
   on two sides (see `url_dataset.time_group_split`):

         train  bootstrap + oldest collected   fits the trees
         valid  next ~15%                       early stopping
         calib  next ~15%                       calibration and thresholds
         test   newest ~40%                     this report only

   Real login pages are split by brand instead of by date.
3. Copy 15% of training rows with their page features blanked, so the model
   scores a link whose page is down as well as one it can see.
4. Train LightGBM, calibrate with isotonic regression, set the malicious and
   suspicious thresholds at 0.1% and 1% false positives on the calib weeks.
5. Check the quality gate on the test weeks and write the bundle. A model
   that fails is still written; the engine treats it as advisory. Exit 2.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from . import __version__, feedback, metrics
from .bundle import CALIBRATION_FILE, MODEL_FILE, REPORT_FILE, write_meta
from .calibration import fit_isotonic
from .train_pe import DEFAULT_PARAMS, THRESHOLDS_FPR, predict, quality_gate
from .url_dataset import UrlSplit, dedupe, read_bootstrap, read_shards, time_group_split, to_split
from .url_features import URL_FEATURES, blank_page

URL_PARAMS = {**DEFAULT_PARAMS, "num_leaves": 63, "min_data_in_leaf": 50}

URL_GATE = {
    "min_test_auc": 0.97,
    "min_test_tpr_at_malicious_threshold": 0.60,
    "max_test_fpr_at_malicious_threshold": 0.003,
    "max_test_ece": 0.05,
    "min_test_benign": 5000,
}

AUGMENT_BLANK_FRAC = 0.15


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d")


def _pct(v) -> str:
    return "n/a" if v is None or (isinstance(v, float) and np.isnan(v)) else f"{100 * v:.2f}%"


def _num(v, digits: int = 4) -> str:
    return "n/a" if v is None or (isinstance(v, float) and np.isnan(v)) else f"{v:.{digits}f}"


def _clean(obj):
    """NaN -> None, so bundle.json is valid JSON."""
    if isinstance(obj, float) and np.isnan(obj):
        return None
    if isinstance(obj, dict):
        return {k: _clean(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean(v) for v in obj]
    return obj


def _part(records, split: UrlSplit) -> dict:
    # Real login pages are split by brand, not by date, so they don't count here.
    dated = split.first_seen[(split.first_seen > 0) & ~split.reference_login]
    return {
        "rows": len(split),
        "malicious": int(split.y.sum()),
        "benign": int((split.y == 0).sum()),
        "bootstrap": int(sum(r.source == "bootstrap" for r in records)),
        "date_range": [_iso(dated.min()), _iso(dated.max())] if len(dated) else None,
    }


def evaluate(booster, calib, thresholds: dict, split: UrlSplit) -> dict:
    raw = predict(booster, split.X)
    prob = calib(raw)
    out = {"rows": len(split), "malicious": int(split.y.sum()), "benign": int((split.y == 0).sum())}
    # Distinct sites behind the benign rows: what a false-positive rate rests on.
    out["benign_sites"] = len(set(split.group[split.y == 0].tolist()))
    if out["malicious"] and out["benign"]:
        out["auc"] = metrics.roc_auc(split.y, raw)
        out["ece"] = metrics.expected_calibration_error(split.y, prob)
        out["brier"] = metrics.brier(split.y, prob)
        out["reliability"] = metrics.reliability(split.y, prob)
    for name, t in thresholds.items():
        out[f"at_{name}_threshold"] = metrics.rates_at(split.y, raw, t)
    out["page_down_share"] = float((~split.page_used).mean()) if len(split) else None
    return out


def _subset_rates(booster, thresholds: dict, split: UrlSplit, mask: np.ndarray, rate: str) -> dict:
    n = int(mask.sum())
    if not n:
        return {rate: None, "n": 0}
    raw = predict(booster, split.X[mask])
    r = metrics.rates_at(split.y[mask], raw, thresholds["malicious"])
    return {rate: r[rate], "n": n}


def _address_only(booster, thresholds: dict, split: UrlSplit) -> dict:
    if not len(split):
        return {"auc": None, "tpr": None, "fpr": None}
    X = np.stack([blank_page(x) for x in split.X])
    raw = predict(booster, X)
    r = metrics.rates_at(split.y, raw, thresholds["malicious"])
    auc = metrics.roc_auc(split.y, raw) if split.y.any() and (split.y == 0).any() else None
    return {"auc": auc, "tpr": r["tpr"], "fpr": r["fpr"]}


def url_quality_gate(test: dict, gate: dict) -> dict:
    g = quality_gate(test, {k: v for k, v in gate.items() if k != "min_test_benign"})
    benign = test.get("benign_sites", 0)
    need = int(gate["min_test_benign"])
    g["checks"].append({"check": f"benign test sites >= {need}", "value": benign, "passed": benign >= need})
    g["passed"] = all(c["passed"] for c in g["checks"])
    g["limits"] = gate
    return g


def write_report(path: Path, meta: dict) -> None:
    ev, t, gate = meta["evaluation"], meta["thresholds"], meta["quality_gate"]
    test = ev["test"]
    m, s = test.get("at_malicious_threshold", {}), test.get("at_suspicious_threshold", {})
    lines = [
        f"# URL model {meta['model_version']}",
        "",
        "## Gate",
        "",
        f"**{'PASSED' if gate['passed'] else 'FAILED'}**"
        + ("" if gate["passed"] else ": the engine will show this model's predictions as advisory, without a vote"),
        "",
    ]
    for c in gate["checks"]:
        v = c["value"]
        lines.append(f"- {'PASS' if c['passed'] else 'FAIL'}: {c['check']} (got {v if v is None or isinstance(v, int) else round(v, 5)})")
    lines += [
        "",
        "## Test",
        "",
        f"The newest weeks, never used for training or thresholds: {test['rows']:,} pages, "
        f"{test['malicious']:,} phishing and {test['benign']:,} benign, from {test.get('benign_sites', 0):,} benign sites.",
        "",
        f"- ROC AUC: {_num(test.get('auc'))}",
        f"- Malicious threshold (set at {_pct(t['malicious_fpr_target'])} false positives on the calibration weeks): "
        f"detects {_pct(m.get('tpr'))} of phishing, false positives {_pct(m.get('fpr'))}",
        f"- Suspicious threshold (set at {_pct(t['suspicious_fpr_target'])}): "
        f"detects {_pct(s.get('tpr'))}, false positives {_pct(s.get('fpr'))}",
        f"- Calibration: ECE {_num(test.get('ece'))}, Brier {_num(test.get('brier'))}",
        f"- Pages that were down or redirected away (scored on the address alone): {_pct(test.get('page_down_share'))}",
        "",
        "## Missed by feeds",
        "",
        "Phishing links in the test weeks that neither URLhaus nor Safe Browsing listed when they were "
        "collected. This is what the model is for: catching what the feeds miss.",
        "",
    ]
    mf = ev["test_missed_by_feeds"]
    lines.append(
        f"- Detected at the malicious threshold: {_pct(mf['tpr'])} of {mf['n']:,}"
        if mf["n"]
        else "- No test links have a feed lookup. Set ABUSE_CH_API_KEY and GOOGLE_SAFE_BROWSING_API_KEY on the worker."
    )
    rl = ev["reference_logins"]
    lines += [
        "",
        "## Real login pages",
        "",
        "Real sign-in pages of brands the model never trained on. Any flagged here is a false positive "
        "on exactly the kind of page phishing copies.",
        "",
        f"- Flagged at the malicious threshold: {_pct(rl['fpr'])} of {rl['n']:,}" if rl["n"] else "- None in the test weeks.",
        "",
        "## Address only",
        "",
        "The test pages scored as if the page were down, from the address and redirects alone.",
        "",
        f"- ROC AUC: {_num(ev['address_only']['auc'])}",
        f"- At the malicious threshold: detects {_pct(ev['address_only']['tpr'])}, "
        f"false positives {_pct(ev['address_only']['fpr'])}",
        "",
        "## Data",
        "",
        "| Part | Rows | Phishing | Benign | Bootstrap | Dates (real logins aside) | Used for |",
        "|---|---:|---:|---:|---:|---|---|",
    ]
    uses = {"train": "training the trees", "valid": "early stopping", "calib": "calibration and thresholds", "test": "this report only"}
    for name, use in uses.items():
        p = ev["splits"][name]
        dr = p.get("date_range") or ["", ""]
        lines.append(f"| {name} | {p['rows']:,} | {p['malicious']:,} | {p['benign']:,} | {p['bootstrap']:,} | {dr[0]} to {dr[1]} | {use} |")
    d = ev["data"]
    lines += [
        "",
        f"- Records read: {d['read']:,}; exact duplicates dropped: {d['duplicates']:,}; "
        f"dropped so no domain or page crosses splits: {d['dropped_for_groups']:,}",
        f"- Training rows copied with the page blanked: {d['augmented']:,}",
        f"- Bootstrap folders skipped (no URL in info.txt): {d['bootstrap_skipped']:,}",
        "- Sources: " + ", ".join(f"{k} {v:,}" for k, v in sorted(d["sources"].items())),
        "- Status: " + ", ".join(f"{k} {v:,}" for k, v in sorted(d["statuses"].items())),
        "",
        f"Trees: {meta['training']['num_trees']}. Model file: {meta['training']['model_bytes'] / 1e6:.1f} MB. "
        f"Trained in {meta['training']['seconds'] / 60:.1f} min.",
        "",
    ]
    if "feedback" in meta:
        lines += [""] + feedback.summary_lines(meta["feedback"])
    path.write_text("\n".join(lines))


def _url_feedback(path, graded: tuple[UrlSplit, ...]) -> dict:
    """Confirmed link reports: the newest fifth held out to score past
    mistakes, the rest for training, minus any whose domain the model is
    graded on."""
    records = feedback.read_url_feedback(Path(path))
    held_mask = feedback.holdout_mask(np.array([r.first_seen for r in records], dtype=np.int64))
    held = [r for r, h in zip(records, held_mask) if h]
    graded_domains = set().union(*(set(s.group.tolist()) for s in graded))
    trainable, dropped = feedback.drop_held_domains([r for r, h in zip(records, held_mask) if not h], graded_domains)
    _log(f"  feedback: {len(records)} read, {len(trainable)} to train, {len(held)} held out, {dropped} dropped for domain")
    return {
        "read": len(records),
        "train": to_split(trainable) if trainable else None,
        "held": to_split(held) if held else None,
        "dropped": dropped,
    }


def train(args: argparse.Namespace) -> dict:
    import lightgbm as lgb

    data_dir, out_dir = Path(args.data_dir).expanduser(), Path(args.out_dir).expanduser()
    _log(f"reading {data_dir}")
    records = list(read_shards(data_dir))
    boot_stats: dict = {}
    if args.bootstrap:
        records += list(read_bootstrap(Path(args.bootstrap).expanduser(), boot_stats))
    if not records:
        raise SystemExit(f"no records in {data_dir}" + (f" or {args.bootstrap}" if args.bootstrap else ""))
    read = len(records)
    records = dedupe(records)
    duplicates = read - len(records)
    train_r, valid_r, calib_r, test_r = time_group_split(records, args.valid_frac, args.calib_frac, args.test_frac)
    kept = sum(map(len, (train_r, valid_r, calib_r, test_r)))
    out_dir.mkdir(parents=True, exist_ok=True)

    _log("extracting features")
    train_s = to_split(train_r, augment_blank_frac=AUGMENT_BLANK_FRAC)
    valid_s, calib_s, test_s = to_split(valid_r), to_split(calib_r), to_split(test_r)
    parts = {"train": (train_r, train_s), "valid": (valid_r, valid_s), "calib": (calib_r, calib_s), "test": (test_r, test_s)}
    for name, (recs, s) in parts.items():
        _log(f"  {name}: {len(s):,} rows, {int(s.y.sum()):,} phishing")
        if name != "train" and not len(s):
            raise SystemExit(f"the {name} split is empty: collect more days of data")

    fb = _url_feedback(args.feedback, (valid_s, calib_s, test_s)) if args.feedback else None
    X_fit, y_fit, w_fit = train_s.X, train_s.y, None
    if fb and fb["train"] is not None:
        X_fit = np.concatenate([train_s.X, fb["train"].X])
        y_fit = np.concatenate([train_s.y, fb["train"].y])
        w_fit = np.concatenate([np.ones(len(train_s)), np.full(len(fb["train"]), feedback.FEEDBACK_WEIGHT)])

    params = {**URL_PARAMS, "num_threads": args.workers or os.cpu_count() or 1}
    for key in ("num_leaves", "learning_rate", "min_data_in_leaf"):
        if getattr(args, key):
            params[key] = getattr(args, key)

    _log("training LightGBM")
    started = time.time()
    dtrain = lgb.Dataset(X_fit, label=y_fit, weight=w_fit, free_raw_data=True)
    dvalid = lgb.Dataset(valid_s.X, label=valid_s.y, reference=dtrain)
    booster = lgb.train(
        params, dtrain, num_boost_round=args.max_rounds, valid_sets=[dvalid], valid_names=["valid"],
        callbacks=[lgb.early_stopping(args.early_stopping, verbose=False), lgb.log_evaluation(100)],
    )  # fmt: skip
    seconds = time.time() - started
    if booster.best_iteration:
        booster = lgb.Booster(model_str=booster.model_to_string(num_iteration=booster.best_iteration))

    _log("calibrating and setting thresholds on the calibration weeks")
    calib_raw = predict(booster, calib_s.X)
    calibrator = fit_isotonic(calib_raw, calib_s.y)
    thresholds = {name: metrics.threshold_at_fpr(calib_s.y, calib_raw, fpr) for name, fpr in THRESHOLDS_FPR.items()}
    if thresholds["suspicious"] > thresholds["malicious"]:
        thresholds["suspicious"] = thresholds["malicious"]

    _log("evaluating on the test weeks")
    test_eval = evaluate(booster, calibrator, thresholds, test_s)
    missed = (test_s.y == 1) & (test_s.missed_by_feeds == 1.0)
    gate_limits = {**URL_GATE, **{k: v for k, v in vars(args).items() if k in URL_GATE and v is not None}}
    gate = url_quality_gate(test_eval, gate_limits)

    version = args.version or datetime.now(timezone.utc).strftime("url-%Y%m%d-%H%M")
    model_path = out_dir / MODEL_FILE
    booster.save_model(str(model_path))
    (out_dir / CALIBRATION_FILE).write_text(json.dumps(calibrator.to_json()) + "\n")

    train_groups = set(train_s.group.tolist()) | set(valid_s.group.tolist()) | set(calib_s.group.tolist())
    meta = {
        "model_version": version,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "trainer": f"verdyx_ml {__version__}",
        "dataset": "verdyx url collector" + (" + Phishpedia bootstrap" if args.bootstrap else ""),
        "thresholds": {
            "malicious": thresholds["malicious"],
            "suspicious": thresholds["suspicious"],
            "malicious_fpr_target": THRESHOLDS_FPR["malicious"],
            "suspicious_fpr_target": THRESHOLDS_FPR["suspicious"],
            "malicious_probability": float(calibrator(thresholds["malicious"])),
            "suspicious_probability": float(calibrator(thresholds["suspicious"])),
        },
        "evaluation": {
            "splits": {name: _part(recs, s) for name, (recs, s) in parts.items()},
            "groups_in_train_and_test": len(train_groups & set(test_s.group.tolist())),
            "test": test_eval,
            "test_missed_by_feeds": _subset_rates(booster, thresholds, test_s, missed, "tpr"),
            "reference_logins": _subset_rates(booster, thresholds, test_s, test_s.reference_login & (test_s.y == 0), "fpr"),
            "address_only": _address_only(booster, thresholds, test_s),
            "data": {
                "read": read,
                "duplicates": duplicates,
                "dropped_for_groups": len(records) - kept,
                "augmented": len(train_s) - len(train_r),
                "bootstrap_skipped": boot_stats.get("skipped", 0),
                "sources": dict(Counter(r.source for r in records)),
                "statuses": dict(Counter(r.status for r in records)),
            },
        },
        "quality_gate": gate,
        "training": {
            "params": params,
            "num_trees": booster.num_trees(),
            "seconds": seconds,
            "model_bytes": model_path.stat().st_size,
        },
    }
    if fb:
        held = fb["held"]
        flagged = predict(booster, held.X) >= thresholds["malicious"] if held is not None else np.zeros(0, bool)
        meta["feedback"] = {
            "read": fb["read"],
            "trained": 0 if fb["train"] is None else len(fb["train"]),
            "held_out": 0 if held is None else len(held),
            "dropped_for_domain": fb["dropped"],
            "weight": feedback.FEEDBACK_WEIGHT,
            "past_mistakes": feedback.past_mistakes(np.zeros(0) if held is None else held.y, flagged),
        }
    meta = _clean(meta)
    write_meta(out_dir, meta, features=URL_FEATURES)
    write_report(out_dir / REPORT_FILE, meta)
    _log(f"wrote {out_dir} (quality gate {'passed' if gate['passed'] else 'FAILED'})")
    return meta


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--data-dir", required=True, help="the collector's shards, copied from the worker")
    p.add_argument("--out-dir", required=True, help="where to write the model bundle")
    p.add_argument("--bootstrap", help="Phishpedia folder with phish_sample_30k and benign_sample_30k (training only)")
    p.add_argument("--valid-frac", type=float, default=0.15)
    p.add_argument("--calib-frac", type=float, default=0.15)
    p.add_argument("--test-frac", type=float, default=0.4)
    p.add_argument("--max-rounds", type=int, default=3000)
    p.add_argument("--early-stopping", type=int, default=100)
    p.add_argument("--num-leaves", type=int)
    p.add_argument("--learning-rate", type=float)
    p.add_argument("--min-data-in-leaf", type=int)
    p.add_argument("--workers", type=int)
    p.add_argument("--version", help="model version label (default: url-YYYYMMDD-HHMM)")
    p.add_argument("--feedback", help="confirmed link reports exported from the admin page (verdyx-feedback-url.jsonl.gz)")
    for k, v in URL_GATE.items():
        p.add_argument("--" + k.replace("_", "-"), dest=k, type=int if k == "min_test_benign" else float, help=f"quality gate (default {v})")
    args = p.parse_args(argv)
    meta = train(args)
    return 0 if meta["quality_gate"]["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
