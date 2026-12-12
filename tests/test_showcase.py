"""Showcase page data: committed replay matches the release, numbers match results/."""
import importlib.util
import json
from pathlib import Path

import pytest

from aws_lambda import scorer

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("build_showcase", ROOT / "scripts" / "build_showcase.py")
bs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bs)

SHOWCASE = ROOT / "docs" / "data" / "showcase.js"


def _committed() -> dict:
    text = SHOWCASE.read_text(encoding="utf-8")
    return json.loads(text.split("=", 1)[1].strip().rstrip(";"))


def test_alert_id_formula_matches_scorer():
    assert bs.alert_id_for("replay-0001", "xgb-live-v2.1") == scorer.alert_id_for("replay-0001", "xgb-live-v2.1")


@pytest.mark.parametrize("is_attack,alert,expected", [
    (True, True, "detected"), (True, False, "missed"),
    (False, True, "false_alarm"), (False, False, "cleared"),
])
def test_outcome(is_attack, alert, expected):
    assert bs.outcome(is_attack, alert) == expected


def test_results_are_read_not_retyped():
    r = bs.summarise_results()
    ev = json.loads((ROOT / "results" / "eval_v2.json").read_text())["levels"]["L6_live"]["test"]
    assert r["in_distribution"]["detection"]["value"] == ev["operating_points"]["0.01"]["detection_rate"]
    assert r["in_distribution"]["detection"]["source"] == "results/eval_v2.json"
    # Headline numbers quoted in the README.
    assert round(r["in_distribution"]["detection"]["value"], 3) == 0.776
    assert r["cic_ids2018"]["attack_hits"]["value"] == 1
    assert r["cic_ids2018"]["attack_flows"]["value"] == 2_234_214
    assert round(r["ctu13"]["botnet_recall_non_dns_http"]["value"], 4) == 0.0064
    assert round(r["ctu13"]["normal_fpr_non_dns_http"]["value"], 4) == 0.0236
    g = r["guardrails"]
    assert round(g["cic_fpr_release_threshold"]["value"], 3) == 0.067
    assert round(g["cic_fpr_per_sensor_threshold"]["value"], 3) == 0.009
    assert g["lab_scan_model_alerts"]["value"] == 0
    assert len(g["lab_attack_psi_vs_site"]["value"]) == 4
    assert r["protocol"]["split_sizes"]["value"] == {"train": 105867, "val": 22686, "test": 22686}
    ladder = {row["level"]: row for row in r["ladder"]["value"]}
    assert ladder["L6_live"]["n_features"] == 21 and ladder["L6_live"]["servable"]
    assert round(ladder["L0_full"]["detection"], 3) == 0.779


def test_committed_replay_is_internally_consistent():
    d = _committed()
    fixture = json.loads((ROOT / "tests" / "fixtures" / "smoke_flows.json").read_text())
    assert len(d["flows"]) == len(fixture["flows"])
    assert d["results"] == bs.summarise_results(), "rerun scripts/build_showcase.py"
    deploy_thr = d["results"]["in_distribution"]["threshold"]["value"]
    assert d["threshold"] == pytest.approx(deploy_thr)
    counts = {}
    for f, src in zip(d["flows"], fixture["flows"]):
        assert f["true_label"] == src["label"]
        assert f["alert"] == (f["attack_score"] >= d["threshold"] - 1e-6)
        assert f["outcome"] == bs.outcome(f["is_attack"], f["alert"])
        assert (f["alert_id"] is not None) == f["alert"]
        assert len(f["top_features"]) == 5
        counts[f["outcome"]] = counts.get(f["outcome"], 0) + 1
    assert counts == d["counts"]


@pytest.mark.skipif(not (bs.DEFAULT_BUNDLE / "model.ubj").exists(), reason="released bundle not present")
def test_committed_replay_matches_release_bundle():
    fresh = bs.build(bs.DEFAULT_BUNDLE)
    assert fresh["flows"] == _committed()["flows"], "rerun scripts/build_showcase.py"
