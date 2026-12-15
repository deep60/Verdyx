"""Confirmed reports of wrong verdicts, as training examples.

The admin page exports one gzipped JSON Lines file per model
(`verdyx-feedback-pe.jsonl.gz`, `verdyx-feedback-url.jsonl.gz`). Each line
is one report the site owner confirmed:

    PE:  {"id", "label", "confirmed_at", "featureset", "vector"}
    URL: {"id", "label", "confirmed_at", "url", "final_url", "redirects"}

`label` is 1 for malicious, 0 for safe; `confirmed_at` is unix seconds. PE
vectors send NaN as null. URL examples are address-only: the page is never
kept.

Feedback goes into training only, with extra weight, never into valid,
calib or test. The newest fifth (by confirmation date) is held out and
scores the "Past mistakes" section of the report, so that number is not
measured on examples the model learned from.
"""

from __future__ import annotations

import gzip
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import numpy as np

from .url_dataset import UrlRecord

FEEDBACK_WEIGHT = 5.0
HOLDOUT_FRAC = 0.2


def _lines(path: Path) -> Iterator[dict]:
    with gzip.open(Path(path).expanduser(), "rt", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


@dataclass
class PeFeedback:
    X: np.ndarray  # float32 [n, dim]
    y: np.ndarray  # int8
    confirmed_at: np.ndarray  # int64
    skipped_featureset: int = 0

    def __len__(self) -> int:
        return len(self.y)

    def take(self, mask: np.ndarray) -> "PeFeedback":
        return PeFeedback(self.X[mask], self.y[mask], self.confirmed_at[mask], self.skipped_featureset)


def read_pe_feedback(path: Path, featureset: str, dim: int) -> PeFeedback:
    """PE examples whose vectors match this trainer's feature layout. Lines
    from another layout (an older model's features) are skipped and counted."""
    rows, ys, dates, skipped = [], [], [], 0
    for obj in _lines(path):
        vec = obj.get("vector")
        if obj.get("featureset") != featureset or not isinstance(vec, list) or len(vec) != dim:
            skipped += 1
            continue
        rows.append([math.nan if v is None else float(v) for v in vec])
        ys.append(int(obj["label"]))
        dates.append(int(obj["confirmed_at"]))
    X = np.array(rows, dtype=np.float32).reshape(len(rows), dim)
    return PeFeedback(X, np.array(ys, dtype=np.int8), np.array(dates, dtype=np.int64), skipped)


def read_url_feedback(path: Path) -> list[UrlRecord]:
    """Link examples as address-only records (no page)."""
    return [
        UrlRecord(
            url=str(obj["url"]),
            final_url=obj.get("final_url"),
            redirects=[str(u) for u in obj.get("redirects") or []],
            html=None,
            first_seen=int(obj["confirmed_at"]),
            label=int(obj["label"]),
            source="feedback",
            status="ok",
            missed_by_feeds=None,
        )
        for obj in _lines(path)
    ]


def holdout_mask(confirmed_at: np.ndarray, frac: float = HOLDOUT_FRAC) -> np.ndarray:
    """True for the newest floor(frac * n) examples. Ties go to the later
    rows, so the result doesn't depend on a sort's stability."""
    n = len(confirmed_at)
    k = int(math.floor(frac * n))
    mask = np.zeros(n, dtype=bool)
    if k:
        order = np.lexsort((np.arange(n), np.asarray(confirmed_at)))
        mask[order[-k:]] = True
    return mask


def drop_held_domains(records: list[UrlRecord], held: set[str]) -> tuple[list[UrlRecord], int]:
    """Drop feedback whose registered domain is in valid, calib or test, so
    feedback never teaches the model the answers it's graded on."""
    kept = [r for r in records if r.domain not in held]
    return kept, len(records) - len(kept)


def past_mistakes(y: np.ndarray, flagged: np.ndarray) -> dict:
    """How many held-out examples the new model gets right, per label."""
    y, flagged = np.asarray(y), np.asarray(flagged, dtype=bool)
    mal, safe = y == 1, y == 0
    return {
        "malicious": {"right": int((flagged & mal).sum()), "total": int(mal.sum())},
        "safe": {"right": int((~flagged & safe).sum()), "total": int(safe.sum())},
    }


def _sequence_base():
    try:
        import lightgbm as lgb

        return lgb.Sequence
    except Exception:  # pragma: no cover - lightgbm is a training dependency
        return object


class Stacked(_sequence_base()):
    """Rows of `a` then `b`, without copying `a` (it may be a memmap of
    millions of rows). LightGBM reads it in batches, as float64."""

    batch_size = 65_536

    def __init__(self, a: np.ndarray, b: np.ndarray):
        if a.shape[1:] != b.shape[1:]:
            raise ValueError(f"feature widths differ: {a.shape[1:]} vs {b.shape[1:]}")
        self.a, self.b = a, b
        self.n_a = len(a)

    def __len__(self) -> int:
        return self.n_a + len(self.b)

    def __getitem__(self, idx):
        if isinstance(idx, slice):
            start, stop, step = idx.indices(len(self))
            if step != 1:
                return np.stack([self[i] for i in range(start, stop, step)])
            parts = []
            if start < self.n_a:
                parts.append(np.asarray(self.a[start:min(stop, self.n_a)]))
            if stop > self.n_a:
                parts.append(np.asarray(self.b[max(start - self.n_a, 0):stop - self.n_a]))
            return (np.concatenate(parts) if len(parts) > 1 else parts[0]).astype(np.float64)
        if idx < 0:
            idx += len(self)
        return np.asarray(self.a[idx] if idx < self.n_a else self.b[idx - self.n_a], dtype=np.float64)


def summary_lines(fb: dict) -> list[str]:
    """The "Past mistakes" section of report.md."""
    lines = ["## Past mistakes", ""]
    if fb["held_out"]:
        lines.append(f"Confirmed reports the model didn't train on (the newest {fb['held_out']}):")
        lines.append("")
        for label in ("malicious", "safe"):
            p = fb["past_mistakes"][label]
            lines.append(f"- {label}: {p['right']} of {p['total']} right")
    else:
        lines.append("Too few confirmed reports to hold any out.")
    lines.append("")
    lines.append(f"- confirmed reports read: {fb['read']}, trained on: {fb['trained']} (weight {fb['weight']:g})")
    if "skipped_featureset" in fb:
        lines.append(f"- skipped (made with another feature layout): {fb['skipped_featureset']}")
    if "dropped_for_domain" in fb:
        lines.append(f"- dropped (domain is in the validation, calibration or test data): {fb['dropped_for_domain']}")
    lines.append("")
    return lines
