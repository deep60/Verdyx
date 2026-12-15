"""What a model's feature vector means, shared by every model the service runs.

A `FeatureSet` names a model family ("pe", "url"), its vector length, a name
for every position, and how to put a position's value into words. Bundles
record the set they were trained on, and serving refuses a bundle from another
set or another layout of the same set.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Sequence


@dataclass(frozen=True)
class FeatureInfo:
    index: int
    group: str
    name: str
    # For hashing-trick buckets: (kind, bucket, n_buckets). None otherwise.
    hashed: tuple[str, int, int] | None = None


@dataclass(frozen=True)
class FeatureSet:
    name: str
    version: int | str
    dim: int
    infos: Callable[[], Sequence[FeatureInfo]]
    # (info, value, raw extraction) -> a short phrase for a reason line
    describe: Callable[[FeatureInfo, float, dict], str]
    group_labels: dict[str, str]


def layout_hash(fs: FeatureSet) -> str:
    """Fingerprint of the feature layout (names and order)."""
    h = hashlib.sha256()
    for info in fs.infos():
        h.update(f"{info.index}\t{info.group}\t{info.name}\n".encode())
    return h.hexdigest()[:16]


def featureset_id(fs: FeatureSet) -> str:
    """Which feature layout a stored vector was made with: "<version>:<layout hash>".
    A vector is only usable by a model trained on the same id."""
    return f"{fs.version}:{layout_hash(fs)}"
