"""Explain a verdict with exact SHAP values.

LightGBM computes TreeSHAP natively (`pred_contrib=True`): for each feature, how
much it pushed this file's score toward malicious (positive) or clean
(negative), in log-odds, adding up exactly to the model's raw output. No
sampling and no separate explainer model.

Contributions are then made readable by the model's feature set: for PE,
hashed features name the actual imports, sections and exports that fell into
the bucket. The largest pushes are summed by group for a one-line summary.
"""

from __future__ import annotations

from typing import Any

import numpy as np

from .featureset import FeatureSet
from .pe_features import PE_FEATURES
from .pe_features import PE_GROUP_LABELS as GROUP_LABELS  # noqa: F401  (old name)


def explain(
    contributions: np.ndarray,
    vector: np.ndarray,
    raw: dict,
    top_k: int = 8,
    features: FeatureSet = PE_FEATURES,
) -> dict[str, Any]:
    """Turn one row of `pred_contrib` output into reasons.

    `contributions` has FEATURE_DIM + 1 values; the last is the bias (the
    model's average output), so bias + sum(features) == raw log-odds.
    """
    infos = features.infos()
    contrib = np.asarray(contributions, dtype=np.float64).ravel()
    bias, feats = float(contrib[-1]), contrib[:-1]
    if len(feats) != len(infos):
        raise ValueError(f"expected {len(infos)} contributions, got {len(feats)}")

    order = np.argsort(-np.abs(feats))
    reasons = []
    for i in order[:top_k]:
        c = float(feats[i])
        if c == 0.0:
            break
        info = infos[i]
        reasons.append(
            {
                "feature": info.name,
                "group": info.group,
                "description": features.describe(info, float(vector[i]), raw),
                "value": float(vector[i]),
                "contribution": round(c, 4),
                "direction": "malicious" if c > 0 else "benign",
            }
        )

    groups: dict[str, float] = {}
    for info, c in zip(infos, feats):
        if c:
            groups[info.group] = groups.get(info.group, 0.0) + float(c)
    group_list = sorted(
        (
            {"group": g, "label": features.group_labels.get(g, g), "contribution": round(v, 4)}
            for g, v in groups.items()
        ),
        key=lambda r: -abs(r["contribution"]),
    )

    pushing = [r for r in reasons if r["direction"] == "malicious"][:3]
    if pushing:
        summary = "Main reasons: " + "; ".join(r["description"] for r in pushing)
    else:
        summary = "Nothing pushed the score toward malicious"

    return {
        "method": "TreeSHAP (LightGBM pred_contrib), log-odds of the raw model score",
        "base_value": round(bias, 4),
        "raw_log_odds": round(bias + float(feats.sum()), 4),
        "summary": summary,
        "reasons": reasons,
        "groups": group_list[:6],
    }
