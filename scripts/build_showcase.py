"""
Build the data behind the static showcase page (docs/index.html).

    python scripts/build_showcase.py                                  # default bundle + paths
    python scripts/build_showcase.py --bundle models/bundles/xgb-live-v2.1

The page is a replay, not a live feed. Nothing here calls AWS:

1. Scores the committed smoke fixture (tests/fixtures/smoke_flows.json: 66
   held-out UNSW-NB15 test flows, the same ones CI sends through the deployed
   stack) with the released bundle, through the same InferenceBundle code the
   scorer Lambda runs. Each flow gets its attack score, calibrated P(attack),
   most likely attack type, alert decision and top-5 TreeSHAP features.
2. Copies headline numbers out of results/*.json (never retyped by hand), each
   tagged with the file and key it came from, so the page can cite its source.

Writes docs/data/showcase.js as `window.SHOWCASE = {...}` so the page works
from file:// as well as from GitHub Pages (no fetch, no server).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))  # same import root as the Lambda zip

from inference.bundle import InferenceBundle

DEFAULT_BUNDLE = ROOT / "models" / "bundles" / "xgb-live-v2.1"
FIXTURE = ROOT / "tests" / "fixtures" / "smoke_flows.json"
RESULTS = ROOT / "results"
OUT = ROOT / "docs" / "data" / "showcase.js"
REPLAY_SENSOR = "replay"
LAB_ATTACK_PHASES = ("scan", "web_scan", "http_flood", "ssh_bruteforce")
SHOWN_FEATURES = ("proto", "service", "state", "dur", "sbytes", "dbytes", "spkts", "dpkts")


def alert_id_for(flow_id: str, model_version: str) -> str:
    """Same formula as aws_lambda.scorer.alert_id_for (checked in tests)."""
    return hashlib.sha256(f"{flow_id}|{model_version}".encode()).hexdigest()[:32]


def outcome(is_attack: bool, alert: bool) -> str:
    if is_attack:
        return "detected" if alert else "missed"
    return "false_alarm" if alert else "cleared"


def score_flows(bundle: InferenceBundle, fixture: dict) -> list[dict]:
    flows = fixture["flows"]
    X = bundle.transform([f["features"] for f in flows])
    proba = bundle.predict_proba(X)
    scores = bundle.attack_score(proba)
    calibrated = bundle.attack_probability(scores)
    types = bundle.attack_type(proba)
    contribs = bundle.contributions(X)

    rows = []
    for i, f in enumerate(flows):
        score = float(scores[i])
        alert = score >= bundle.threshold
        is_attack = f["label"] != bundle.benign_class
        flow_id = f"{REPLAY_SENSOR}-{i:04d}"
        rows.append({
            "flow_id": flow_id,
            "alert_id": alert_id_for(flow_id, bundle.version) if alert else None,
            "true_label": f["label"],
            "is_attack": is_attack,
            "attack_score": round(score, 6),
            "p_attack_calibrated": round(float(calibrated[i]), 4),
            "predicted_type": bundle.class_names[int(types[i])],
            "alert": bool(alert),
            "outcome": outcome(is_attack, alert),
            "features": {k: f["features"][k] for k in SHOWN_FEATURES},
            "top_features": [
                {"feature": t["feature"], "shap": round(t["shap"], 4),
                 "value": f["features"].get(t["feature"])}
                for t in bundle.top_contributions(contribs[i], k=5)
            ],
        })
    return rows


def _get(data: Any, dotted: str) -> Any:
    for key in dotted.split("|"):
        data = data[int(key)] if isinstance(data, list) else data[key]
    return data


def _metric(results_dir: Path, file: str, key: str) -> dict:
    """One number plus where it came from. Keys use `|` because some JSON
    keys contain dots (e.g. operating point "0.01")."""
    value = _get(json.loads((results_dir / file).read_text(encoding="utf-8")), key)
    return {"value": value, "source": f"results/{file}", "key": key.replace("|", " > ")}


def _ladder(results_dir: Path) -> list[dict]:
    """Every feature-ablation level at the deployed 1% FPR operating point."""
    levels = json.loads((results_dir / "eval_v2.json").read_text(encoding="utf-8"))["levels"]
    rows = []
    for name, lv in levels.items():
        op = lv["test"]["operating_points"]["0.01"]
        rows.append({"level": name, "servable": lv["servable"], "n_features": lv["n_features"],
                     "detection": op["detection_rate"], "fpr": op["fpr"], "macro_f1": lv["test"]["macro_f1"]})
    return sorted(rows, key=lambda r: -r["detection"])


def summarise_results(results_dir: Path = RESULTS) -> dict:
    def m(file: str, key: str) -> dict:
        return _metric(results_dir, file, key)

    l6 = "levels|L6_live|test"
    cic = "models|release|summary"
    ctu = "summary"
    return {
        "in_distribution": {
            "detection": m("eval_v2.json", f"{l6}|operating_points|0.01|detection_rate"),
            "detection_ci": m("eval_v2.json", f"{l6}|bootstrap_at_deploy_threshold|detection_rate_95ci"),
            "fpr": m("eval_v2.json", f"{l6}|operating_points|0.01|fpr"),
            "threshold": m("eval_v2.json", f"{l6}|operating_points|0.01|threshold"),
            "operating_points": m("eval_v2.json", f"{l6}|operating_points"),
            "ece_raw": m("eval_v2.json", f"{l6}|attack_score_ece_raw"),
            "ece_calibrated": m("eval_v2.json", f"{l6}|attack_score_ece_calibrated"),
        },
        "protocol": {
            "protocol": m("eval_v2.json", "protocol"),
            "selection_metric": m("eval_v2.json", "selection_metric"),
            "split_sizes": m("eval_v2.json", "split_sizes"),
            "xgboost_version": m("eval_v2.json", "xgboost_version"),
            "macro_f1": m("eval_v2.json", f"{l6}|macro_f1"),
            "attack_type_accuracy": m("eval_v2.json", f"{l6}|attack_type_accuracy_at_score_0.5"),
        },
        "ladder": {
            "value": _ladder(results_dir),
            "source": "results/eval_v2.json",
            "key": "levels > * > (servable, n_features, test > operating_points > 0.01, test > macro_f1)",
        },
        "cic_ids2018": {
            "attack_hits": m("cic_ids2018.json", f"{cic}|attack_detection|hits"),
            "attack_flows": m("cic_ids2018.json", f"{cic}|attack_detection|flows"),
            "ordinary_fpr": m("cic_ids2018.json", f"{cic}|ordinary_hosts_fpr_confirmation|rate"),
        },
        "ctu13": {
            "botnet_recall_non_dns_http": m(
                "ctu13.json", f"{ctu}|botnet_detection_primary_untruncated|dns_http_vs_other|non_dns_http|rate"),
            "botnet_recall_dns_http": m(
                "ctu13.json", f"{ctu}|botnet_detection_primary_untruncated|dns_http_vs_other|dns_or_http|rate"),
            "normal_fpr_non_dns_http": m(
                "ctu13.json", f"{ctu}|normal_fpr_untruncated_scen9|dns_http_vs_other|non_dns_http|rate"),
        },
        "guardrails": {
            "cic_fpr_release_threshold": m(
                "cic_site_adaptation.json", "models|release|site_test|fpr_ordinary_hosts|rate"),
            "cic_fpr_per_sensor_threshold": m(
                "cic_site_adaptation.json", "models|release|site_test_per_sensor_threshold|fpr_ordinary_hosts|rate"),
            "lab_benign_psi_vs_training": m(
                "zeek_lab.json", "phases|benign|drift_vs_training_reference|max_feature_psi"),
            "lab_benign_psi_vs_site": m(
                "zeek_lab.json", "phases|benign|drift_vs_site_baseline|max_feature_psi"),
            "lab_attack_psi_vs_site": {
                "value": sorted(
                    json.loads((results_dir / "zeek_lab.json").read_text(encoding="utf-8"))
                    ["phases"][ph]["drift_vs_site_baseline"]["max_feature_psi"]
                    for ph in LAB_ATTACK_PHASES),
                "source": "results/zeek_lab.json",
                "key": "phases > {scan, web_scan, http_flood, ssh_bruteforce} > drift_vs_site_baseline > max_feature_psi",
            },
            "lab_scan_flows": m("zeek_lab.json", "phases|scan|flows"),
            "lab_scan_model_alerts": m("zeek_lab.json", "phases|scan|alerts"),
            "lab_scan_trw_failed_contacts": m(
                "zeek_lab.json", "phases|scan|scan_detections|0|failed_first_contacts"),
        },
        "real_wifi": {
            "tls_fpr_release": m("real_wifi_tls_quic_fpr.json",
                                 "bidirectional_flows_dpkts_gt_0_by_service|ssl|fpr_release"),
            "tls_fpr_site": m("real_wifi_tls_quic_fpr.json",
                              "bidirectional_flows_dpkts_gt_0_by_service|ssl|fpr_site"),
            "quic_tls_fpr_release": m("real_wifi_tls_quic_fpr.json",
                                      "bidirectional_flows_dpkts_gt_0_by_service|quic,ssl|fpr_release"),
        },
    }


def build(bundle_dir: Path, fixture_path: Path = FIXTURE, results_dir: Path = RESULTS) -> dict:
    bundle = InferenceBundle.load(bundle_dir)
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    flows = score_flows(bundle, fixture)
    counts: dict[str, int] = {}
    for f in flows:
        counts[f["outcome"]] = counts.get(f["outcome"], 0) + 1
    return {
        "model_version": bundle.version,
        "threshold": bundle.threshold,
        "n_features": len(bundle.feature_names),
        "fixture_source": fixture.get("source"),
        "counts": counts,
        "flows": flows,
        "results": summarise_results(results_dir),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--bundle", type=Path, default=DEFAULT_BUNDLE)
    p.add_argument("--out", type=Path, default=OUT)
    args = p.parse_args(argv)
    if not (args.bundle / "model.ubj").exists():
        print(f"bundle not found at {args.bundle} (models/ is gitignored; "
              "export or download the release first)", file=sys.stderr)
        return 1
    data = build(args.bundle)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        "// Generated by scripts/build_showcase.py. Do not edit by hand.\n"
        f"window.SHOWCASE = {json.dumps(data, indent=1, default=_np_default)};\n",
        encoding="utf-8", newline="\n",
    )
    print(f"wrote {args.out.relative_to(ROOT)}: {len(data['flows'])} flows, {data['counts']}")
    return 0


def _np_default(obj: Any) -> Any:
    if isinstance(obj, np.generic):
        return obj.item()
    raise TypeError(f"not serialisable: {type(obj).__name__}")


if __name__ == "__main__":
    raise SystemExit(main())
