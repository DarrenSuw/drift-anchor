"""
Drift on mixed days: how much of a day must be attack traffic before the
daily drift alarm fires, and what does benign change alone do?

    python scripts/drift_dilution.py                 # reads data/lab/<run>/*/conn.log

The lab benchmark (scripts/zeek_lab.py) reads PSI on windows that are pure
attack traffic, which is an upper bound: a real day mixes an attack into
benign traffic, and the mix dilutes the shift. This measures the dilution,
from conn.logs the lab already captured (no new traffic is generated).

Comparisons, each a site baseline (inference.drift.site_reference, what
scripts/site_baseline.py uploads) and a "day" scored against it:
  * same_workload : one run's two benign windows, each as the other's
                    baseline. The question the site baseline is for: the
                    same network, later.
  * different_run : one run's benign traffic as the baseline for another
                    run's. The runs differ in small, known ways (the report
                    records each run's HTTP Host header), so this measures
                    what a benign change to the workload does on its own.
The day is that benign traffic with the day-run's nmap SYN scan mixed in at
attack share f, scored with the drift job's own PSI code and rule: the alarm
fires when the day's largest per-feature PSI exceeds 0.25 (MaxFeaturePSI >
drift_psi_alarm_threshold).

Two readings per comparison:
  * exact curve : binned proportions are linear in the mix, so a day with
    attack share f has proportions (1 - f) p_benign + f p_scan. This is the
    PSI a very large day converges to; its value at f = 0 is the benign
    floor (the day with no attack at all).
  * finite days : N flows a day, drawn from the two pools, N_SIMS times per
    (N, f): the alarm probability, including false alarms at f = 0.

Caveat, stated in the report: each flow keeps the features it was captured
with. Interleaving the scan into benign traffic would also change the ct_*
windows of benign flows next to it; the scan is dense (1,032 flows in
seconds), so its own flows see mostly each other either way.

Writes results/drift_dilution.json.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from src.config import DATA_DIR, RESULTS_DIR  # noqa: E402
from inference.drift import psi, site_reference  # noqa: E402

PSI_ALARM = 0.25            # infra: drift_psi_alarm_threshold; alarm is MaxFeaturePSI > it
BENIGN_WINDOWS = ("baseline", "benign")
ATTACK_WINDOW = "scan"
# Up to pure attack traffic, so an alarm that only comes on above 50% is still found.
FRACTIONS = np.unique(np.concatenate([[0.0], np.geomspace(1e-4, 1.0, 90)]))
DAY_SIZES = (1_000, 10_000, 100_000)
SIM_FRACTIONS = (0.0, 0.001, 0.003, 0.01, 0.03, 0.1)
N_SIMS = 200
SEED = 42
SCORE = "attack_score"


# ─── binning: the drift job's proportions, as per-row bin indices ────────────

def bin_index(ref: dict, values) -> np.ndarray:
    """Bin of each value under a reference entry; bincount of this equals
    inference.drift.proportions(ref, values) times len(values)."""
    if ref["type"] == "numeric":
        return np.searchsorted(np.asarray(ref["edges"]), np.asarray(values, dtype=np.float64), side="right")
    index = {c: i for i, c in enumerate(ref["categories"])}
    return np.array([index.get(str(v), len(ref["categories"])) for v in values], dtype=int)


def n_bins(ref: dict) -> int:
    return len(ref["proportions"])


def indexed(reference: dict, records: list[dict], scores: np.ndarray) -> dict[str, np.ndarray]:
    """Bin indices per referenced feature (and the attack score) for one pool."""
    out = {name: bin_index(ref, [r[name] for r in records])
           for name, ref in reference["features"].items() if all(name in r for r in records)}
    out[SCORE] = bin_index(reference[SCORE], scores)
    return out


def _refs(reference: dict) -> dict[str, dict]:
    return {**reference["features"], SCORE: reference[SCORE]}


def pool_proportions(reference: dict, idx: dict[str, np.ndarray],
                     weights: np.ndarray | None = None) -> dict[str, np.ndarray]:
    refs = _refs(reference)
    out = {}
    for name, ix in idx.items():
        counts = np.bincount(ix, weights=weights, minlength=n_bins(refs[name]))
        out[name] = counts / max(counts.sum(), 1e-12)
    return out


def feature_psis(reference: dict, props: dict[str, np.ndarray]) -> dict[str, float]:
    refs = _refs(reference)
    return {name: psi(refs[name]["proportions"], p) for name, p in props.items() if name != SCORE}


def day_psi(reference: dict, props: dict[str, np.ndarray]) -> dict:
    refs = _refs(reference)
    per_feature = feature_psis(reference, props)
    top = max(per_feature, key=per_feature.get)
    return {"max_feature_psi": per_feature[top], "top_feature": top,
            "attack_score_psi": psi(refs[SCORE]["proportions"], props[SCORE]),
            "features_over_alarm": sum(v > PSI_ALARM for v in per_feature.values())}


def mixture(benign: dict[str, np.ndarray], attack: dict[str, np.ndarray], f: float) -> dict[str, np.ndarray]:
    return {name: (1.0 - f) * benign[name] + f * attack[name] for name in benign}


def exact_curve(reference: dict, benign: dict, attack: dict, fractions=FRACTIONS) -> list[dict]:
    return [{"attack_share": float(f), **day_psi(reference, mixture(benign, attack, f))} for f in fractions]


def first_alarm_share(curve: list[dict], threshold: float = PSI_ALARM) -> float | None:
    """Smallest attack share from which the alarm stays on (every larger
    share also fires); None if it never fires. 0.0 means the benign day
    alone already fires."""
    on = [row["max_feature_psi"] > threshold for row in curve]
    if not on[-1]:
        return None
    k = len(on) - 1
    while k > 0 and on[k - 1]:
        k -= 1
    return curve[k]["attack_share"]


def refine_alarm_share(reference: dict, benign: dict, attack: dict, curve: list[dict],
                       threshold: float = PSI_ALARM, iters: int = 40) -> float | None:
    """first_alarm_share, sharpened by bisection between the last quiet grid
    point and the first alarming one (the grid steps ~11% apart)."""
    share = first_alarm_share(curve, threshold)
    if not share:
        return share
    k = next(i for i, row in enumerate(curve) if row["attack_share"] == share)
    lo, hi = curve[k - 1]["attack_share"], share
    for _ in range(iters):
        mid = 0.5 * (lo + hi)
        if day_psi(reference, mixture(benign, attack, mid))["max_feature_psi"] > threshold:
            hi = mid
        else:
            lo = mid
    return hi


def simulate_days(reference: dict, benign_idx: dict, attack_idx: dict, n: int, f: float,
                  sims: int, rng: np.random.Generator) -> dict:
    """N-flow days drawn from the pools (rows with replacement)."""
    refs = _refs(reference)
    nb, na = len(next(iter(benign_idx.values()))), len(next(iter(attack_idx.values())))
    peaks, alarms = [], 0
    for _ in range(sims):
        n_attack = rng.binomial(n, f)
        wb = rng.multinomial(n - n_attack, np.full(nb, 1.0 / nb)).astype(float)
        wa = rng.multinomial(n_attack, np.full(na, 1.0 / na)).astype(float)
        props = {}
        for name in benign_idx:
            m = n_bins(refs[name])
            props[name] = (np.bincount(benign_idx[name], weights=wb, minlength=m)
                           + np.bincount(attack_idx[name], weights=wa, minlength=m)) / n
        reading = day_psi(reference, props)
        peaks.append(reading["max_feature_psi"])
        alarms += reading["max_feature_psi"] > PSI_ALARM
    return {"flows_per_day": n, "attack_share": f, "alarm_probability": alarms / sims,
            "median_max_feature_psi": float(np.median(peaks))}


# ─── comparisons ─────────────────────────────────────────────────────────────

def comparisons(runs: dict[str, dict]) -> list[dict]:
    """same_workload: one run's two benign windows, each as the other's
    baseline. different_run: every ordered pair of runs, all benign windows."""
    out = []
    for name, run in runs.items():
        w = run["windows"]
        if all(k in w for k in BENIGN_WINDOWS):
            for ref_w, day_w in (BENIGN_WINDOWS, BENIGN_WINDOWS[::-1]):
                out.append({"kind": "same_workload", "name": f"{name}: {ref_w} -> {day_w}",
                            "reference": w[ref_w], "day": w[day_w], "scan": run["scan"]})
    for ref_name, ref_run in runs.items():
        for day_name, day_run in runs.items():
            if ref_name != day_name:
                out.append({"kind": "different_run", "name": f"{ref_name} -> {day_name}",
                            "ref_run": ref_name, "day_run": day_name,
                            "reference": [r for v in ref_run["windows"].values() for r in v],
                            "day": [r for v in day_run["windows"].values() for r in v],
                            "scan": day_run["scan"],
                            "same_http_host": ref_run["http_hosts"] == day_run["http_hosts"]})
    return out


def summarise(rows: list[dict]) -> dict:
    """Per comparison kind: how often the benign day alone alarms, and the
    attack share at which the alarm comes on where it does not."""
    floors = [r["benign_floor"]["max_feature_psi"] for r in rows]
    quiet = [r for r in rows if r["first_alarm_share"]]   # benign day alone does not alarm
    days = [r["max_day_flows_one_scan_alarms"] for r in quiet]
    shares = [r["first_alarm_share"] for r in quiet]
    return {
        "comparisons": len(rows),
        "benign_day_alone_alarms": sum(f > PSI_ALARM for f in floors),
        "benign_floor_range": [min(floors), max(floors)] if floors else None,
        "first_alarm_share_range": [min(shares), max(shares)] if shares else None,
        "max_day_flows_one_scan_alarms_range": [min(days), max(days)] if days else None,
    }


def run_comparison(c: dict, scores, rng: np.random.Generator, categorical, training_ref: dict) -> dict:
    reference = site_reference(c["reference"], scores(c["reference"]), categorical,
                               training_ref["features"], training_ref[SCORE]["edges"])
    b_idx = indexed(reference, c["day"], scores(c["day"]))
    a_idx = indexed(reference, c["scan"], scores(c["scan"]))
    p_benign, p_scan = pool_proportions(reference, b_idx), pool_proportions(reference, a_idx)
    curve = exact_curve(reference, p_benign, p_scan)
    share = refine_alarm_share(reference, p_benign, p_scan, curve)
    crossing = day_psi(reference, mixture(p_benign, p_scan, share)) if share is not None else None
    out = {
        "kind": c["kind"],
        "reference_flows": len(c["reference"]),
        "day_benign_flows": len(c["day"]),
        "scan_flows": len(c["scan"]),
        "benign_floor": curve[0],
        "benign_floor_feature_psi": {k: round(v, 4) for k, v in
                                     sorted(feature_psis(reference, p_benign).items(), key=lambda kv: -kv[1])},
        "first_alarm_share": share,
        "top_feature_at_first_alarm": crossing["top_feature"] if crossing else None,
        # One full scan of this size trips the alarm only on days smaller than this.
        "max_day_flows_one_scan_alarms": int(len(c["scan"]) / share) if share else None,
        "pure_attack": exact_curve(reference, p_benign, p_scan, [1.0])[0],
        "exact_curve": curve,
        "simulated_days": [simulate_days(reference, b_idx, a_idx, n, f, N_SIMS, rng)
                           for n in DAY_SIZES for f in SIM_FRACTIONS],
    }
    if "same_http_host" in c:
        out["same_http_host"] = c["same_http_host"]
    return out


def with_request_bytes(records: list[dict], delta: int) -> list[dict]:
    """HTTP flows with `delta` bytes added to what the client sent (sbytes),
    i.e. the same requests with a Host header that much longer."""
    out = []
    for r in records:
        if r.get("proto") == "tcp" and r.get("service") == "http" and r.get("sbytes", 0) > 0:
            r = {**r, "sbytes": r["sbytes"] + delta}
        out.append(r)
    return out


def host_header_control(c: dict, runs: dict[str, dict], categorical, training_ref: dict) -> dict | None:
    """Two runs with one Host header each, of different lengths: is the
    cross-run sbytes shift that header? Re-reads sbytes PSI after giving the
    day's requests the reference run's header length. Only sbytes is
    adjusted; features derived from it (smean, sload) are left as captured."""
    ref_hosts, day_hosts = runs[c["ref_run"]]["http_hosts"], runs[c["day_run"]]["http_hosts"]
    if len(ref_hosts) != 1 or len(day_hosts) != 1 or len(ref_hosts[0]) == len(day_hosts[0]):
        return None
    delta = len(ref_hosts[0]) - len(day_hosts[0])
    reference = site_reference(c["reference"], np.zeros(len(c["reference"])), categorical,
                               training_ref["features"], training_ref[SCORE]["edges"])
    if "sbytes" not in reference["features"]:
        return None
    ref = reference["features"]["sbytes"]

    def sbytes_psi(day):
        return psi(ref["proportions"], np.bincount(bin_index(ref, [r["sbytes"] for r in day]),
                                                   minlength=n_bins(ref)) / len(day))
    return {"host_length_difference_bytes": delta, "sbytes_psi": sbytes_psi(c["day"]),
            "sbytes_psi_with_reference_host_length": sbytes_psi(with_request_bytes(c["day"], delta))}


# ─── lab data ────────────────────────────────────────────────────────────────

def http_hosts(http_log: Path) -> list[str]:
    """Distinct HTTP Host headers in a Zeek http.log (empty if none)."""
    if not http_log.exists():
        return []
    lines = http_log.read_text(encoding="utf-8").splitlines()
    fields = next((ln.split("\t")[1:] for ln in lines if ln.startswith("#fields")), [])
    if "host" not in fields:
        return []
    col = fields.index("host")
    return sorted({ln.split("\t")[col] for ln in lines if ln and not ln.startswith("#")})


def load_runs(lab_dir: Path) -> dict[str, dict]:
    """Per lab run with a scan and at least one benign window: feature records
    per window, via the sensor's own parser and extractor, and the HTTP Host
    headers its benign traffic carried."""
    from src.ingestion.feature_extractor import FlowFeatureExtractor
    from src.ingestion.zeek_parser import build_messages_from_conn_log

    def records(conn: Path) -> list[dict]:
        return [m["features"] for m in build_messages_from_conn_log(conn, "lab-dilution", FlowFeatureExtractor())]

    runs = {}
    for run in sorted(p for p in lab_dir.iterdir() if p.is_dir()):
        windows = {w: records(run / w / "conn.log") for w in BENIGN_WINDOWS if (run / w / "conn.log").exists()}
        scan_log = run / ATTACK_WINDOW / "conn.log"
        if windows and scan_log.exists():
            runs[run.name] = {"windows": windows, "scan": records(scan_log),
                              "http_hosts": sorted({h for w in windows for h in http_hosts(run / w / "http.log")})}
    return runs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab-dir", type=Path, default=DATA_DIR / "lab")
    ap.add_argument("--version", default="xgb-live-v2.1")
    args = ap.parse_args()

    from inference.bundle import InferenceBundle

    bundle_dir = ROOT / "models" / "bundles" / args.version
    bundle = InferenceBundle.load(bundle_dir)
    training_ref = json.loads((bundle_dir / "bundle.json").read_text(encoding="utf-8"))["reference"]
    runs = load_runs(args.lab_dir)
    if not runs:
        raise SystemExit(f"no lab runs with benign and scan captures in {args.lab_dir}")

    def scores(records):
        return bundle.attack_score(bundle.predict_proba(bundle.transform(records)))

    rng = np.random.default_rng(SEED)
    results = {}
    for c in comparisons(runs):
        r = results[c["name"]] = run_comparison(c, scores, rng, bundle.categorical, training_ref)
        if c["kind"] == "different_run":
            control = host_header_control(c, runs, bundle.categorical, training_ref)
            if control:
                r["host_header_control"] = control
        print(f"[{c['name']}] {r['kind']} ref {r['reference_flows']} day {r['day_benign_flows']}  "
              f"floor {r['benign_floor']['max_feature_psi']:.3f} ({r['benign_floor']['top_feature']})  "
              f"first alarm at share {r['first_alarm_share']} ({r['top_feature_at_first_alarm']})", flush=True)

    report = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_version": bundle.version,
        "alarm_rule": f"max per-feature PSI vs site baseline > {PSI_ALARM}",
        "attack": "nmap -sS -T4 -p 1-1024 (scripts/zeek_lab.py scan phase)",
        "protocol": ("same_workload: one run's benign windows, each as the other's baseline; "
                     "different_run: one run's benign traffic as the baseline for another's. "
                     "Day = benign + that run's scan at attack share f."),
        "caveat": ("flows keep their captured features; interleaving would also shift ct_* of "
                   "benign flows next to the scan"),
        "runs": {name: {"benign_flows": {w: len(v) for w, v in run["windows"].items()},
                        "scan_flows": len(run["scan"]), "http_hosts": run["http_hosts"]}
                 for name, run in runs.items()},
        "summary": {kind: summarise([r for r in results.values() if r["kind"] == kind])
                    for kind in ("same_workload", "different_run")},
        "sims_per_cell": N_SIMS,
        "seed": SEED,
        "comparisons": results,
    }
    out = RESULTS_DIR / "drift_dilution.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
