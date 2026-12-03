# Sangeeta Sinha | VigilAI Solutions LLC
import json
import os

import pytest

from pii_guard import bench

DIGIT = os.path.join(os.path.dirname(__file__), "..", "..", "targets", "DIGIT-Core")
needs_digit = pytest.mark.skipif(not os.path.isdir(DIGIT), reason="DIGIT-Core clone not present")


def test_build_refuses_non_empty_dir(tmp_path):
    (tmp_path / "keep.txt").write_text("mine")
    with pytest.raises(bench.BenchError):
        bench.build(DIGIT, str(tmp_path))
    assert (tmp_path / "keep.txt").read_text() == "mine"


def test_metrics_math():
    items = [{"id": 1, "cls": "real_leak"}, {"id": 2, "cls": "real_leak"},
             {"id": 3, "cls": "decoy"}]
    m = bench.metrics(items, {1, 3}, 0, 10_000)
    assert m["tp"] == 1 and m["fp"] == 1 and m["fn"] == 1
    assert m["precision"] == 0.5 and m["recall"] == 0.5


@needs_digit
def test_build_and_hash_freeze(tmp_path):
    out = tmp_path / "b"
    labels, digest = bench.build(DIGIT, str(out), seed=5)
    assert digest == bench.sha256(str(out / "labels.json"))
    splits = {i["split"] for i in labels["items"]}
    assert splits == {"dev", "test"}
    dev_files = {i["file"] for i in labels["items"] if i["split"] == "dev"}
    test_files = {i["file"] for i in labels["items"] if i["split"] == "test"}
    assert not dev_files & test_files            # split by file
    bench.load(str(out))
    data = json.loads((out / "labels.json").read_text())
    data["items"][0]["cls"] = "decoy" if data["items"][0]["cls"] != "decoy" else "real_leak"
    (out / "labels.json").write_text(json.dumps(data))
    with pytest.raises(bench.BenchError):
        bench.load(str(out))


def test_shipped_benchmark_hash_matches():
    here = os.path.join(os.path.dirname(__file__), "..", "benchmark")
    if not os.path.exists(os.path.join(here, "labels.json")):
        pytest.skip("benchmark not built")
    bench.load(here)
    model = json.load(open(os.path.join(os.path.dirname(__file__), "..", "pii_guard", "data",
                                        "sie_model.json")))
    assert model["labels_sha256"] == bench.sha256(os.path.join(here, "labels.json"))
