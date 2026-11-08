"""
Does a little training data from the watched network fix the model?

    python scripts/cic_ids2018.py fetch            # captures, Zeek, label windows
    python scripts/cic_site_adaptation.py          # -> results/cic_site_adaptation.json

The cross-dataset evaluation (scripts/cic_ids2018.py) found the served
release blind on CSE-CIC-IDS2018 (1 alert on 2.2M attack flows) and loud on
its benign hosts (7% false alarms). This is the deployment's answer put to
the test: label some of the watched network's own traffic (what the
analyst feedback loop produces) and train on it.

Setup: the network's first two captured days are "what the site has
labelled so far"; its later days are the future.
  * site train   Wed 14-02 and Thu 15-02: the four ordinary hosts, the
                 victim's other traffic, and three attacks (SSH brute
                 force, DoS GoldenEye, DoS Slowloris)
  * site test    Fri 16-02, Thu 22-02, Fri 23-02: the same hosts on later
                 days, and attacks never in training (DoS Hulk, web brute
                 force, XSS, SQL injection)
  * validation   the last VAL_FRACTION of each training day's benign
                 traffic by time (the threshold is set there, at 1% benign
                 FPR, as a site would set it on recent traffic it trusts),
                 and a random VAL_FRACTION of training attacks (early
                 stopping only; never used for the threshold)
FTP brute force and DoS SlowHTTPTest are left out of everything: every one
of their flows is a refused connection (scripts/cic_ids2018.py), so they
carry no attack and would teach "RST means attack".

Models, all on the same 21 L6_live features and the release's encoding:
  release                 the served 10-class model, its own threshold
  unsw_binary             binary XGBoost on UNSW-NB15 only (the control:
                          same model form as the adapted one)
  unsw_binary_rethreshold the same model, threshold re-set at 1% on the
                          site's validation traffic (the cheapest fix:
                          no new labels for attacks, only trusted benign)
  site_adapted            binary XGBoost on UNSW-NB15 + site train, each
                          (source, class) cell weighted equally; threshold
                          at 1% on site validation traffic
Each is scored on the site test days and on UNSW-NB15's test split.

Writes results/cic_site_adaptation.json.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

_spec = importlib.util.spec_from_file_location("cic_ids2018", ROOT / "scripts" / "cic_ids2018.py")
cic = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cic)

OUT = ROOT / "results" / "cic_site_adaptation.json"
VERSION = "xgb-live-v2.1"
HOSTS = cic.ORDINARY_HOSTS
TRAIN_DAYS = ("Wednesday-14-02-2018", "Thursday-15-02-2018")
TEST_DAYS = ("Friday-16-02-2018", "Thursday-22-02-2018", "Friday-23-02-2018")
NOT_ATTACKS = {"FTP-BruteForce", "DoS attacks-SlowHTTPTest"}  # refused connections only
VAL_FRACTION = 0.25
TARGET_FPR = 0.01
SEED = 42
BENIGN = ""  # label of benign rows in the cached matrices


# ─── per-day labelled matrices (cached) ──────────────────────────────────────

def labelled_day(day: str, bundle) -> dict[str, np.ndarray]:
    """Encoded features, label ('' benign), group and start time for one day:
    the victim's traffic (labelled exactly as scripts/cic_ids2018.py does)
    and the four ordinary hosts. Undocumented dominant sources and the
    refused-connection 'attacks' are dropped."""
    cache = cic.DATA / day / "site_matrix.npz"
    if cache.exists():
        z = np.load(cache, allow_pickle=False)
        return {k: z[k] for k in z.files}
    cfg, d = cic.DAYS[day], cic.DATA / day
    windows = cic.schedule_windows(day, json.loads((d / "windows.json").read_text(encoding="utf-8")))
    victim = cic.load_flows([d / f"victim-{m.replace('.pcap', '')}" / "conn.log" for m in cfg["members"]],
                            f"cic-{day}-victim")
    attackers, _, unconfirmed = cic.confirm_attackers(windows, cic.find_attackers(victim, cfg["victim"], windows))
    rows, labels, groups, ts = [], [], [], []
    for f in victim:
        lab = cic.assign_label(f, cfg["victim"], windows, attackers)
        if lab and lab[0] in NOT_ATTACKS:
            continue
        if not lab and f["dst_ip"] == cfg["victim"] and f["src_ip"] in unconfirmed:
            continue
        rows.append(f["features"]); labels.append(lab[0] if lab else BENIGN); groups.append("victim"); ts.append(f["ts"])
    del victim
    for h in HOSTS:
        log = d / f"host-capEC2AMAZ-O4EL3NG-{h}" / "conn.log"
        if not log.exists():
            raise SystemExit(f"missing {log}: run `python scripts/cic_ids2018.py fetch --all-hosts` first")
        for f in cic.load_flows([log], f"cic-{day}-{h}"):
            rows.append(f["features"]); labels.append(BENIGN); groups.append(f"host {h}"); ts.append(f["ts"])
    out = {"X": bundle.transform(rows), "label": np.array(labels), "group": np.array(groups),
           "ts": np.array(ts, dtype=np.float64)}
    np.savez_compressed(cache, **out)
    return out


def time_split(ts: np.ndarray, groups: np.ndarray, frac: float = VAL_FRACTION) -> np.ndarray:
    """True for the last `frac` of each group's rows by start time."""
    val = np.zeros(len(ts), dtype=bool)
    for g in np.unique(groups):
        m = groups == g
        cut = np.quantile(ts[m], 1 - frac)
        val[m] = ts[m] >= cut
    return val


def validation_split(ts: np.ndarray, groups: np.ndarray, y: np.ndarray, rng: np.random.Generator,
                     frac: float = VAL_FRACTION) -> np.ndarray:
    """Benign rows: the last `frac` of each group by time, cut on benign rows
    only (the server's attack bursts must not move its benign cutoff).
    Attack rows: a random `frac`, for early stopping only."""
    val = np.zeros(len(y), dtype=bool)
    benign = y == 0
    val[benign] = time_split(ts[benign], groups[benign], frac)
    val[~benign] = rng.random(int((~benign).sum())) < frac
    return val


def cell_weights(source: np.ndarray, y: np.ndarray) -> np.ndarray:
    """Each (source, class) cell gets equal total weight."""
    w = np.zeros(len(y), dtype=np.float64)
    cells = [(s, c) for s in np.unique(source) for c in (0, 1) if ((source == s) & (y == c)).any()]
    for s, c in cells:
        m = (source == s) & (y == c)
        w[m] = len(y) / (len(cells) * m.sum())
    return w


# ─── models ──────────────────────────────────────────────────────────────────

def fit_binary(X, y, w, Xv, yv):
    import xgboost as xgb
    params = {"objective": "binary:logistic", "eta": 0.05, "max_depth": 6, "subsample": 0.8,
              "colsample_bytree": 0.8, "eval_metric": "logloss", "seed": SEED, "tree_method": "hist",
              "verbosity": 0}
    booster = xgb.train(params, xgb.DMatrix(X, label=y, weight=w), 3000,
                        evals=[(xgb.DMatrix(Xv, label=yv), "val")], early_stopping_rounds=50, verbose_eval=False)

    def score(Z):
        return booster.predict(xgb.DMatrix(Z), iteration_range=(0, booster.best_iteration + 1))
    return score, int(booster.best_iteration)


def threshold_at(benign_scores: np.ndarray, fpr: float = TARGET_FPR) -> float:
    from src.train_select import threshold_for_fpr
    return threshold_for_fpr(benign_scores, fpr)


def report(scores: np.ndarray, labels: np.ndarray, groups: np.ndarray, t: float,
           in_window: np.ndarray | None = None) -> dict:
    """Detection per attack, false alarms per kind of benign traffic."""
    from src.leave_one_out import wilson_interval

    def rate(mask):
        hits, n = int((scores[mask] >= t).sum()), int(mask.sum())
        return {"flows": n, "hits": hits, "rate": hits / n if n else None, "rate_95ci": wilson_interval(hits, n)}
    benign = labels == BENIGN
    return {
        "threshold": t,
        "attacks": {lb: rate(labels == lb) for lb in sorted(set(labels) - {BENIGN})},
        "all_attacks": rate(~benign),
        "fpr_ordinary_hosts": rate(benign & np.char.startswith(groups, "host")),
        "fpr_victims_other_traffic": rate(benign & (groups == "victim")),
        # A benign flow at the server during a flood shares the flood's ct_*
        # windows; alerts on it are raised while an attack is under way.
        **({"fpr_victims_other_traffic_inside_attack_windows": rate(benign & (groups == "victim") & in_window),
            "fpr_victims_other_traffic_outside_attack_windows": rate(benign & (groups == "victim") & ~in_window)}
           if in_window is not None else {}),
    }


def main() -> int:
    from inference.bundle import InferenceBundle
    from src.config import ABLATION_LADDER
    from src.train_select import NORMAL, load_split

    bundle = InferenceBundle.load(ROOT / "models" / "bundles" / VERSION)
    cols = ABLATION_LADDER["L6_live"]
    assert cols == bundle.feature_names, "bundle and training splits disagree on feature order"

    t0 = time.time()
    site = {day: labelled_day(day, bundle) for day in TRAIN_DAYS + TEST_DAYS}
    print(f"site matrices ready in {time.time() - t0:.0f}s: "
          + ", ".join(f"{d[:3]} {len(v['label']):,}" for d, v in site.items()), flush=True)

    def in_attack_window(day, ts):
        windows = cic.schedule_windows(day, json.loads((cic.DATA / day / "windows.json").read_text(encoding="utf-8")))
        slack = cic.WINDOW_SLACK.total_seconds()
        m = np.zeros(len(ts), dtype=bool)
        for w in windows.values():
            m |= (ts >= w["start"] - slack) & (ts <= w["end"] + slack)
        return m
    for day in site:
        site[day]["in_window"] = in_attack_window(day, site[day]["ts"])
        site[day]["day"] = np.full(len(site[day]["ts"]), day)

    def stack(days):
        parts = [site[d] for d in days]
        return {k: np.concatenate([p[k] for p in parts]) for k in ("X", "label", "group", "ts", "in_window", "day")}
    tr, te = stack(TRAIN_DAYS), stack(TEST_DAYS)
    tr["group"] = np.array([f"{g}|{i}" for g, i in zip(tr["group"], np.repeat(np.arange(len(TRAIN_DAYS)),
                                                                              [len(site[d]["label"]) for d in TRAIN_DAYS]))])
    y_tr = (tr["label"] != BENIGN).astype(int)
    tr_point = np.where(np.char.startswith(tr["group"], "victim"), "victim", "host")
    rng = np.random.default_rng(SEED)
    val = validation_split(tr["ts"], tr["group"], y_tr, rng)

    (Xu, yu_cls), (Xuv, yuv_cls), (Xut, yut_cls) = (
        (lambda X, y: (X[cols].to_numpy(np.float32), y))(*load_split(s)) for s in ("train", "val", "test"))
    yu, yuv, yut = (yu_cls != NORMAL).astype(int), (yuv_cls != NORMAL).astype(int), (yut_cls != NORMAL).astype(int)

    results, models = {}, {}
    # release: 10-class, attack score = 1 - P(Normal)
    def release_score(Z):
        return bundle.attack_score(bundle.predict_proba(Z))
    models["release"] = (release_score, bundle.threshold, None)

    score_u, it_u = fit_binary(Xu, yu, cell_weights(np.zeros(len(yu)), yu), Xuv, yuv)
    models["unsw_binary"] = (score_u, threshold_at(score_u(Xuv)[yuv == 0]), it_u)
    site_val_benign = tr["X"][val & (y_tr == 0)]
    models["unsw_binary_rethreshold"] = (score_u, threshold_at(score_u(site_val_benign)), it_u)

    fit_m = ~val
    X_ad = np.vstack([Xu, tr["X"][fit_m]])
    y_ad = np.concatenate([yu, y_tr[fit_m]])
    src_ad = np.concatenate([np.zeros(len(yu)), np.ones(int(fit_m.sum()))])
    Xv_ad = np.vstack([Xuv, tr["X"][val]])
    yv_ad = np.concatenate([yuv, y_tr[val]])
    w_ad = cell_weights(src_ad, y_ad)
    # Every site training attack was captured at the attacked server, nearly
    # all site benign at ordinary hosts, and the ct_* windows count recent
    # connections at the capture point. A model can learn "seen at the
    # victim" instead of "attack"; the no-ct_* variant and the victim-only
    # AUROC below test for that.
    per_flow = np.array([not c.startswith("ct_") for c in cols])
    for name, keep in (("site_adapted", np.ones(len(cols), dtype=bool)), ("site_adapted_no_ct", per_flow)):
        s, it = fit_binary(X_ad[:, keep], y_ad, w_ad, Xv_ad[:, keep], yv_ad)
        score = (lambda s, keep: (lambda Z: s(Z[:, keep])))(s, keep)
        models[name] = (score, threshold_at(score(site_val_benign)), it)

    from sklearn.metrics import roc_auc_score
    at_victim = te["group"] == "victim"
    train_servers = {cic.DAYS[d]["victim"] for d in TRAIN_DAYS}
    val_benign = val & (y_tr == 0)
    val_host, val_victim = val_benign & (tr_point == "host"), val_benign & (tr_point == "victim")

    def per_sensor(s_site, score):
        t_host = threshold_at(score(tr["X"][val_host]))
        t_vic = threshold_at(score(tr["X"][val_victim]))
        hosts = report(s_site[~at_victim], te["label"][~at_victim], te["group"][~at_victim], t_host)
        victim = report(s_site[at_victim], te["label"][at_victim], te["group"][at_victim], t_vic,
                        te["in_window"][at_victim])
        vb = at_victim & (te["label"] == BENIGN)
        by_day = {}
        for day in TEST_DAYS:
            m = vb & (te["day"] == day)
            hits = int((s_site[m] >= t_vic).sum())
            by_day[f"{day} (server {cic.DAYS[day]['victim']})"] = {"flows": int(m.sum()), "hits": hits,
                                                                   "rate": hits / int(m.sum()) if m.any() else None}
        return {"threshold_hosts": t_host, "threshold_victim": t_vic,
                "fpr_victims_other_traffic_by_day": by_day,
                "fpr_victims_other_traffic_inside_attack_windows": victim["fpr_victims_other_traffic_inside_attack_windows"],
                "fpr_victims_other_traffic_outside_attack_windows": victim["fpr_victims_other_traffic_outside_attack_windows"],
                "validation_benign_rows": {"hosts": int(val_host.sum()), "victim": int(val_victim.sum())},
                "attacks": victim["attacks"], "all_attacks": victim["all_attacks"],
                "fpr_ordinary_hosts": hosts["fpr_ordinary_hosts"],
                "fpr_victims_other_traffic": victim["fpr_victims_other_traffic"]}
    for name, (score, t, it) in models.items():
        s_site, s_unsw = score(te["X"]), score(Xut)
        t_unsw = bundle.threshold if name == "release" else threshold_at(score(Xuv)[yuv == 0])

        def unsw_at(thr):
            alert = s_unsw >= thr
            return {"threshold": float(thr), "detection_rate": float(alert[yut == 1].mean()),
                    "fpr": float(alert[yut == 0].mean())}
        results[name] = {
            "best_iteration": it,
            "features": int(len(cols) if name != "site_adapted_no_ct" else per_flow.sum()),
            "site_test": report(s_site, te["label"], te["group"], t, te["in_window"]),
            # Threshold-free, at the attacked server only: attacks vs that
            # server's own benign traffic, so capture location cannot help.
            "site_test_victim_only_auroc": float(roc_auc_score(te["label"][at_victim] != BENIGN, s_site[at_victim])),
            "site_test_victim_only_auroc_by_server": {
                f"{day} (server {cic.DAYS[day]['victim']}{'' if cic.DAYS[day]['victim'] in train_servers else ', never in training'})":
                    float(roc_auc_score(te["label"][m] != BENIGN, s_site[m]))
                for day in TEST_DAYS for m in [at_victim & (te["day"] == day)]},
            # One threshold per sensor, each at 1% on that sensor's own
            # validation benign traffic: the ordinary hosts' and the server's.
            "site_test_per_sensor_threshold": per_sensor(s_site, score),
            "unsw_test_at_site_threshold": unsw_at(t),
            "unsw_test_at_unsw_threshold": unsw_at(t_unsw),
        }
        r = results[name]
        print(f"[{name}] t={t:.4f}  site attacks {r['site_test']['all_attacks']['rate']:.4f}  "
              f"host FPR {r['site_test']['fpr_ordinary_hosts']['rate']:.4f}  "
              f"victim FPR {r['site_test']['fpr_victims_other_traffic']['rate']:.4f}  "
              f"victim AUROC {r['site_test_victim_only_auroc']:.4f}  "
              f"UNSW@own DR {r['unsw_test_at_unsw_threshold']['detection_rate']:.4f}", flush=True)
        ps = r["site_test_per_sensor_threshold"]
        print("      server FPR by day:", {k[:9] + k[-14:]: round(v["rate"], 4) for k, v in ps["fpr_victims_other_traffic_by_day"].items()}, flush=True)
        print(f"      per-sensor: attacks {ps['all_attacks']['rate']:.4f}  host FPR {ps['fpr_ordinary_hosts']['rate']:.4f}  "
              f"victim FPR {ps['fpr_victims_other_traffic']['rate']:.4f} (inside windows "
              f"{ps['fpr_victims_other_traffic_inside_attack_windows']['rate']:.4f}, outside "
              f"{ps['fpr_victims_other_traffic_outside_attack_windows']['rate']:.4f})", flush=True)

    out = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "release": VERSION,
        "train_days": list(TRAIN_DAYS), "test_days": list(TEST_DAYS),
        "excluded_labels": sorted(NOT_ATTACKS),
        "split": {"site_train_rows": int(fit_m.sum()), "site_val_rows": int(val.sum()),
                  "site_train_attacks": dict(Counter(tr["label"][fit_m & (y_tr == 1)])),
                  "site_test_rows": int(len(te["label"])),
                  "site_test_attacks": dict(Counter(te["label"][te["label"] != BENIGN])),
                  # Where the site training rows were captured, by class: the shortcut's source.
                  "site_train_by_capture_point": {
                      "attack": {"victim": int(((tr_point == "victim") & (y_tr == 1) & fit_m).sum()),
                                 "ordinary hosts": int(((tr_point == "host") & (y_tr == 1) & fit_m).sum())},
                      "benign": {"victim": int(((tr_point == "victim") & (y_tr == 0) & fit_m).sum()),
                                 "ordinary hosts": int(((tr_point == "host") & (y_tr == 0) & fit_m).sum())}}},
        "target_fpr": TARGET_FPR,
        "models": results,
    }
    OUT.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
