"""
Why the release false-alarms on CSE-CIC-IDS2018's ordinary hosts, and
whether a change to the UNSW-NB15 training alone fixes it.

    python scripts/cic_ids2018.py fetch --all-hosts   # captures, Zeek (once)
    python scripts/cic_false_alarms.py                # -> results/cic_false_alarms.json

The cross-dataset evaluation (scripts/cic_ids2018.py) found 7% false alarms
on ordinary Windows hosts, most of them TLS, and that all 63 `ssl` flows in
UNSW-NB15's training split are attacks. The support-floor candidate
(src/support_floor.py) treated that value, and every other rare one, as
unknown, and only moved the rate from 7.1% to 6.0%. This finds out why.

Diagnosis, on the development day only (DEVELOPMENT_DAY's four hosts):
TreeSHAP of the release on its false alerts, per Zeek service, and the
class mix of the UNSW-NB15 training flows that look like those alerts
(inside the 10th-90th percentile box of their byte and packet counts).

Fixes, trained on UNSW-NB15 alone with the deployed protocol (L6_live
encoding, hyperparameters, capped class weights, seed, threshold at 1%
validation-benign FPR). Fixed before any of them was scored on CIC data:
  deployed_config      the release's recipe, retrained (the control)
  support_floor        rare categorical values -> unknown (src/support_floor.py)
  no_ct                without the seven ct_* connection counts: they count
                       recent connections at the capture point, so a host
                       capture (one source, many flows) and a network tap
                       give them different meanings
  no_ct_support_floor  both

Selection rule, also fixed in advance: of the variants whose UNSW-NB15
*validation* detection is within MAX_VAL_DETECTION_DROP of the control's,
the one with the lowest false-alarm rate on the development day's hosts.
It would replace the release only if, on the confirmation hosts (the same
four hosts on the other four days, never used to choose), its false-alarm
rate is at most SHIP_FPR_RATIO of the release's and its UNSW-NB15 test
detection is within MAX_TEST_DETECTION_DROP of the control's.

Writes results/cic_false_alarms.json.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cic = _load("cic_ids2018")
site = _load("cic_site_adaptation")

OUT = ROOT / "results" / "cic_false_alarms.json"
VERSION = "xgb-live-v2.1"
DAYS = tuple(cic.DAYS)
DEVELOPMENT_DAY = cic.DEVELOPMENT_DAY
BENIGN = site.BENIGN
MAX_VAL_DETECTION_DROP = 0.05
MAX_TEST_DETECTION_DROP = 0.05
SHIP_FPR_RATIO = 0.5
SHAPE = ("sbytes", "dbytes", "spkts", "dpkts")


def variants(columns: list[str]) -> dict[str, dict]:
    ct = tuple(c for c in columns if c.startswith("ct_"))
    return {
        "deployed_config": {"drop": (), "support_floor": False},
        "support_floor": {"drop": (), "support_floor": True},
        "no_ct": {"drop": ct, "support_floor": False},
        "no_ct_support_floor": {"drop": ct, "support_floor": True},
    }


def prepare(X: np.ndarray, columns: list[str], drop, rare: dict | None) -> tuple[np.ndarray, list[str]]:
    """X (release encoding, `columns` order) -> the variant's matrix and columns."""
    from src.support_floor import mask_rare
    keep = [i for i, c in enumerate(columns) if c not in set(drop)]
    cols = [columns[i] for i in keep]
    Z = X[:, keep]
    if rare:
        Z = mask_rare(Z, cols, {c: v for c, v in rare.items() if c in cols})
    return Z, cols


def select(results: dict[str, dict], control: str = "deployed_config",
           max_val_drop: float = MAX_VAL_DETECTION_DROP) -> str:
    """Lowest development-day false alarms among variants that keep UNSW
    validation detection within max_val_drop of the control."""
    floor = results[control]["unsw"]["val"]["detection_rate"] - max_val_drop
    ok = [n for n, r in results.items() if r["unsw"]["val"]["detection_rate"] >= floor]
    return min(ok, key=lambda n: results[n]["cic"]["fpr_ordinary_hosts_development"]["rate"])


def ship_decision(chosen: dict, control: dict, release_confirmation_fpr: float) -> dict:
    fpr = chosen["cic"]["fpr_ordinary_hosts_confirmation"]["rate"]
    drop = control["unsw"]["test"]["detection_rate"] - chosen["unsw"]["test"]["detection_rate"]
    fpr_ok = fpr <= SHIP_FPR_RATIO * release_confirmation_fpr
    det_ok = drop <= MAX_TEST_DETECTION_DROP
    return {"ship": bool(fpr_ok and det_ok),
            "confirmation_fpr_vs_release": fpr / release_confirmation_fpr if release_confirmation_fpr else None,
            "needed_fpr_ratio": SHIP_FPR_RATIO, "fpr_criterion_met": bool(fpr_ok),
            "unsw_test_detection_drop": drop, "max_detection_drop": MAX_TEST_DETECTION_DROP,
            "detection_criterion_met": bool(det_ok)}


def shape_box(X: np.ndarray, columns: list[str], features=SHAPE, q=(10, 90)) -> dict[str, tuple[float, float]]:
    return {f: tuple(float(v) for v in np.percentile(X[:, columns.index(f)], q)) for f in features}


def inside(X: np.ndarray, columns: list[str], box: dict) -> np.ndarray:
    m = np.ones(len(X), dtype=bool)
    for f, (lo, hi) in box.items():
        v = X[:, columns.index(f)]
        m &= (v >= lo) & (v <= hi)
    return m


def decode(codes: np.ndarray, vocab: list[str]) -> np.ndarray:
    names = np.array(list(vocab) + ["<unknown>"], dtype=object)
    idx = codes.astype(int)
    return names[np.where((idx >= 0) & (idx < len(vocab)), idx, len(vocab))]


def rate(hits: int, n: int) -> dict:
    from src.leave_one_out import wilson_interval
    return {"flows": int(n), "hits": int(hits), "rate": hits / n if n else None, "rate_95ci": wilson_interval(hits, n)}


def unscale(bundle, X: np.ndarray, columns: list[str], features=SHAPE) -> dict[str, np.ndarray]:
    """Raw values (bytes, packets) of the release-scaled columns `features`."""
    out = {}
    for f in features:
        k = list(bundle.scaled_columns).index(f)
        out[f] = X[:, columns.index(f)].astype(np.float64) * bundle.scaler_scale[k] + bundle.scaler_center[k]
    return out


def at_host_threshold(score: np.ndarray, data: dict, fpr: float = 0.01) -> dict:
    """A threshold set at `fpr` on the development day's host traffic, as a
    per-sensor threshold would be: what it costs on the confirmation hosts
    and what it still detects."""
    from src.train_select import threshold_for_fpr
    benign, host = data["label"] == BENIGN, np.char.startswith(data["group"], "host")
    dev = data["day"] == DEVELOPMENT_DAY
    t = threshold_for_fpr(score[benign & host & dev], fpr)
    alert = score >= t

    def r(m):
        return rate(int(alert[m].sum()), int(m.sum()))
    return {"target_fpr_on_development_hosts": fpr, "threshold": t,
            "fpr_ordinary_hosts_confirmation": r(benign & host & ~dev),
            "attack_detection": r(~benign),
            "attacks": {lb: r(data["label"] == lb) for lb in sorted(set(data["label"]) - {BENIGN})}}


def cic_report(score: np.ndarray, t: float, data: dict) -> dict:
    alert = score >= t
    benign, host = data["label"] == BENIGN, np.char.startswith(data["group"], "host")
    dev = data["day"] == DEVELOPMENT_DAY
    ssl = data["service"] == "ssl"

    def r(m):
        return rate(int(alert[m].sum()), int(m.sum()))
    attack = ~benign
    from sklearn.metrics import roc_auc_score
    hosts_vs_attacks = (attack | (benign & host))
    return {
        "fpr_ordinary_hosts_development": r(benign & host & dev),
        "fpr_ordinary_hosts_confirmation": r(benign & host & ~dev),
        "fpr_ordinary_hosts_tls_confirmation": r(benign & host & ~dev & ssl),
        "fpr_ordinary_hosts_non_tls_confirmation": r(benign & host & ~dev & ~ssl),
        "fpr_victims_other_traffic": r(benign & (data["group"] == "victim")),
        "attack_detection": r(attack),
        "attacks": {lb: r(data["label"] == lb) for lb in sorted(set(data["label"]) - {BENIGN})},
        # Below 0.5: the model ranks this network's attacks under its hosts' benign traffic.
        "auroc_attacks_vs_ordinary_hosts": float(roc_auc_score(attack[hosts_vs_attacks], score[hosts_vs_attacks])),
        "at_1pct_development_host_threshold": at_host_threshold(score, data),
    }


def diagnose(bundle, data: dict, Xtr: np.ndarray, ytr: np.ndarray, columns: list[str]) -> dict:
    """Development day only: what drives the release's false alerts."""
    from src.config import ATTACK_CATEGORIES
    from src.train_select import NORMAL
    m = (data["day"] == DEVELOPMENT_DAY) & np.char.startswith(data["group"], "host")
    X, svc = data["X"][m], data["service"][m]
    s = bundle.attack_score(bundle.predict_proba(X))
    alert = s >= bundle.threshold
    contrib = -bundle.contributions(X)[:, bundle.benign_idx, :-1]
    out = {"flows": int(m.sum()), "alerts": int(alert.sum()), "by_service": {}}
    for name in ("ssl", "dns", "-", "http"):
        a = (svc == name) & alert
        if not (svc == name).any():
            continue
        mean = contrib[a].mean(0) if a.any() else np.zeros(len(columns))
        order = np.argsort(-mean)[:5]
        out["by_service"][name] = {
            **rate(int(a.sum()), int((svc == name).sum())),
            "share_of_alerts": float(a.sum() / max(alert.sum(), 1)),
            "mean_shap_toward_attack_top5": {columns[i]: round(float(mean[i]), 3) for i in order},
            "mean_shap_of_service_itself": round(float(mean[columns.index("service")]), 3),
        }
    tls_alerts = X[(svc == "ssl") & alert]
    box = shape_box(tls_alerts, columns)
    in_box = inside(Xtr, columns, box)
    mix = Counter(ATTACK_CATEGORIES[k] for k in ytr[in_box])
    raw = unscale(bundle, tls_alerts, columns)
    out["tls_false_alerts_shape_raw"] = {f: {f"p{q}": round(float(np.percentile(v, q)), 2) for q in (10, 50, 90)}
                                         for f, v in raw.items()}
    out["unsw_train_flows_shaped_like_tls_alerts"] = {
        "box": "10th-90th percentile of the TLS false alerts' sbytes, dbytes, spkts, dpkts (release scaling)",
        "box_bounds_scaled": {f: list(b) for f, b in box.items()},
        "box_bounds_raw": {f: [out["tls_false_alerts_shape_raw"][f]["p10"], out["tls_false_alerts_shape_raw"][f]["p90"]]
                           for f in box},
        "flows": int(in_box.sum()),
        "attack_share": float((ytr[in_box] != NORMAL).mean()) if in_box.any() else None,
        "classes": {k: v / max(int(in_box.sum()), 1) for k, v in mix.most_common()},
        "unsw_train_attack_share_overall": float((ytr != NORMAL).mean()),
    }
    return out


def main() -> int:
    from inference.bundle import InferenceBundle
    from src.baselines import DEPLOYED, evaluate, fit_xgb
    from src.config import ABLATION_LADDER, RANDOM_SEED
    from src.support_floor import rare_codes
    from src.train_select import attack_score, load_split, sample_weights

    bundle = InferenceBundle.load(ROOT / "models" / "bundles" / VERSION)
    columns = ABLATION_LADDER["L6_live"]
    assert columns == bundle.feature_names, "bundle and training splits disagree on feature order"

    t0 = time.time()
    parts = []
    for day in DAYS:
        d = site.labelled_day(day, bundle)
        d["day"] = np.full(len(d["label"]), day)
        parts.append(d)
    data = {k: np.concatenate([p[k] for p in parts]) for k in ("X", "label", "group", "day")}
    del parts
    data["service"] = decode(data["X"][:, columns.index("service")], bundle.categorical["service"])
    print(f"CIC flows: {len(data['label']):,} ({time.time() - t0:.0f}s)", flush=True)

    unsw = {}
    for s in ("train", "val", "test"):
        X, y = load_split(s)
        unsw[s] = (X[columns].to_numpy(np.float32), y)
    (Xtr, ytr), (Xva, yva), (Xte, yte) = unsw["train"], unsw["val"], unsw["test"]

    diagnosis = diagnose(bundle, data, Xtr, ytr, columns)
    print(json.dumps(diagnosis, indent=1), flush=True)

    rare = rare_codes(Xtr, columns)
    rel = cic_report(bundle.attack_score(bundle.predict_proba(data["X"])), bundle.threshold, data)
    results = {}
    for name, v in variants(columns).items():
        r = rare if v["support_floor"] else None
        Ztr, cols = prepare(Xtr, columns, v["drop"], r)
        Zva, _ = prepare(Xva, columns, v["drop"], r)
        Zte, _ = prepare(Xte, columns, v["drop"], r)
        predict, info = fit_xgb(Ztr, ytr, sample_weights(ytr), Zva, yva, seed=RANDOM_SEED, **DEPLOYED)
        ev = evaluate(predict, Zva, yva, Zte, yte)
        Zc, _ = prepare(data["X"], columns, v["drop"], r)
        results[name] = {"features": len(cols), "dropped": list(v["drop"]), "support_floor": v["support_floor"],
                         **info, "unsw": {"threshold": ev["threshold"], "val": ev["val"], "test": ev["test"]},
                         "cic": cic_report(attack_score(predict(Zc)), ev["threshold"], data)}
        c = results[name]["cic"]
        print(f"{name:22s} UNSW val DR {ev['val']['detection_rate']:.4f} test DR {ev['test']['detection_rate']:.4f}"
              f" | CIC hosts FPR dev {c['fpr_ordinary_hosts_development']['rate']:.4f}"
              f" conf {c['fpr_ordinary_hosts_confirmation']['rate']:.4f}"
              f" | attacks {c['attack_detection']['rate']:.4f} ({time.time() - t0:.0f}s)", flush=True)

    chosen = select(results)
    decision = ship_decision(results[chosen], results["deployed_config"],
                             rel["fpr_ordinary_hosts_confirmation"]["rate"])
    report = {
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "release": VERSION,
        "development_day": DEVELOPMENT_DAY,
        "confirmation_days": [d for d in DAYS if d != DEVELOPMENT_DAY],
        "refused_connection_attacks_left_out": sorted(site.NOT_ATTACKS),
        "diagnosis_development_day": diagnosis,
        "selection_rule": (f"lowest development-day host FPR among variants within {MAX_VAL_DETECTION_DROP:.0%} "
                           "UNSW validation detection of deployed_config"),
        "ship_rule": (f"confirmation host FPR <= {SHIP_FPR_RATIO} x the release's and UNSW test detection "
                      f"within {MAX_TEST_DETECTION_DROP:.0%} of deployed_config"),
        "release_cic": rel,
        "variants": results,
        "selected": chosen,
        "decision": decision,
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"selected {chosen}: {json.dumps(decision)}")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
