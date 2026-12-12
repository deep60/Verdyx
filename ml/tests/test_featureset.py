"""A bundle records which feature set it was trained on, and serving checks it."""

import json

import pytest

from verdyx_ml.bundle import META_FILE, read_meta, write_meta
from verdyx_ml.featureset import FeatureInfo, FeatureSet, layout_hash
from verdyx_ml.pe_features import PE_FEATURES

TOY = FeatureSet(
    name="toy",
    version=1,
    dim=2,
    infos=lambda: (FeatureInfo(0, "a", "first"), FeatureInfo(1, "a", "second")),
    describe=lambda info, value, raw: info.name,
    group_labels={"a": "the toy group"},
)


def test_a_bundle_for_one_feature_set_is_refused_by_another(tmp_path):
    write_meta(tmp_path, {"model_version": "toy-1"}, features=TOY)
    assert json.loads((tmp_path / META_FILE).read_text())["feature_set"] == "toy"
    with pytest.raises(ValueError, match="feature set"):
        read_meta(tmp_path, PE_FEATURES)
    assert read_meta(tmp_path, TOY).version == "toy-1"


def test_old_pe_bundles_without_feature_set_still_load(tmp_path):
    write_meta(tmp_path, {"model_version": "pe-1"})
    meta = json.loads((tmp_path / META_FILE).read_text())
    del meta["feature_set"]
    (tmp_path / META_FILE).write_text(json.dumps(meta))
    assert read_meta(tmp_path).version == "pe-1"


def test_layout_hash_depends_on_names_and_order():
    swapped = FeatureSet(
        name="toy",
        version=1,
        dim=2,
        infos=lambda: (FeatureInfo(0, "a", "second"), FeatureInfo(1, "a", "first")),
        describe=TOY.describe,
        group_labels=TOY.group_labels,
    )
    assert layout_hash(TOY) == layout_hash(TOY)
    assert layout_hash(TOY) != layout_hash(swapped)
