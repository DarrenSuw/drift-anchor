"""
Cross-dataset evaluation on real malware traffic: CTU-13 (Stratosphere Lab,
CVUT Prague, 2011) through the same real-Zeek + L6_live pipeline as
CSE-CIC-IDS2018.

    python scripts/ctu13.py fetch       # download pcaps + binetflow labels and run Zeek
    python scripts/ctu13.py evaluate    # match labels, score xgb-live-v2.1, run TreeSHAP -> results/ctu13.json

Reuses scripts/cic_ids2018.py's Zeek, bundle-loading, rate/CI, and summary
utilities rather than duplicating pipeline logic.

Label rules
-----------
* CTU-13 binetflow rows are bucketed as:
    From-Botnet -> attack ("Botnet")
    From-Normal / flow=Normal -> benign ("Normal")
    To-Botnet / To-Normal / Background -> excluded (documented per scenario)
* Scenario 9's normal-capture-20110817.pcap (recorded pre-infection, full
  untruncated packets) serves as the untruncated Normal baseline after
  excluding the 72 external RDP scan flows from 82.162.140.147 documented in
  Scenario 9's README.
* Scenario 5 (Virut) is evaluated both on its untruncated botnet-only capture
  (primary Virut attack set, preserving Zeek DPI `service`) and on its complete
  payload-truncated router capture (providing Scenario 5 `Normal` flows plus
  a direct full-vs-truncated sensitivity check without double-counting Virut
  attacks in the aggregate).

Writes results/ctu13.json.
"""
from __future__ import annotations

import argparse
import bz2
import csv
import importlib.util
import json
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))


def _load_cic():
    spec = importlib.util.spec_from_file_location("cic_ids2018", ROOT / "scripts" / "cic_ids2018.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cic = _load_cic()

DATA = ROOT / "data" / "ctu13"
OUT = ROOT / "results" / "ctu13.json"
CTU_TZ = timezone(timedelta(hours=2))  # August 2011 captures are CEST (UTC+2)
TIME_SLACK_S = 5.0
SHAP_SAMPLE_PER_SCENARIO = 2000
BASE_URL = "https://mcfp.felk.cvut.cz/publicDatasets"

SCENARIOS = {
    "scen1_neris": {
        "scenario_id": 1,
        "botnet_dir": "CTU-Malware-Capture-Botnet-42",
        "family": "Neris",
        "date": "2011-08-10",
        "truncated_payloads": False,
        "pcap_name": "botnet-capture-20110810-neris.pcap",
        "pcap_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-42/botnet-capture-20110810-neris.pcap",
        "zeek_subdir": "zeek_botnet",
        "binetflow_name": "capture20110810.binetflow",
        "binetflow_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-42/detailed-bidirectional-flow-labels/capture20110810.binetflow",
        "role": "botnet_full_packets",
    },
    "scen3_rbot": {
        "scenario_id": 3,
        "botnet_dir": "CTU-Malware-Capture-Botnet-44",
        "family": "RBot",
        "date": "2011-08-12",
        "truncated_payloads": False,
        "pcap_name": "botnet-capture-20110812-rbot.pcap",
        "pcap_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-44/botnet-capture-20110812-rbot.pcap",
        "zeek_subdir": "zeek_botnet",
        "binetflow_name": "capture20110812.binetflow",
        "binetflow_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-44/detailed-bidirectional-flow-labels/capture20110812.binetflow",
        "role": "botnet_full_packets",
    },
    "scen5_virut_full": {
        "scenario_id": 5,
        "botnet_dir": "CTU-Malware-Capture-Botnet-46",
        "family": "Virut",
        "date": "2011-08-15",
        "truncated_payloads": False,
        "pcap_name": "botnet-capture-20110815-fast-flux.pcap",
        "pcap_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-46/botnet-capture-20110815-fast-flux.pcap",
        "zeek_subdir": "zeek_botnet",
        "binetflow_name": "capture20110815-2.binetflow",
        "binetflow_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-46/detailed-bidirectional-flow-labels/capture20110815-2.binetflow",
        "role": "botnet_full_packets",
    },
    "scen5_virut_trunc": {
        "scenario_id": 5,
        "botnet_dir": "CTU-Malware-Capture-Botnet-46",
        "family": "Virut",
        "date": "2011-08-15",
        "truncated_payloads": True,
        "pcap_name": "capture20110815-2.truncated.pcap",
        "pcap_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-46/capture20110815-2.truncated.pcap.bz2",
        "zeek_subdir": "zeek_full_truncated",
        "binetflow_name": "capture20110815-2.binetflow",
        "binetflow_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-46/detailed-bidirectional-flow-labels/capture20110815-2.binetflow",
        "role": "truncated_router_diagnostic",
    },
    "scen9_normal": {
        "scenario_id": 9,
        "botnet_dir": "CTU-Malware-Capture-Botnet-50",
        "family": "Normal (pre-infection VMs)",
        "date": "2011-08-17",
        "truncated_payloads": False,
        "pcap_name": "normal-capture-20110817.pcap",
        "pcap_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-50/normal-capture-20110817.pcap",
        "zeek_subdir": "zeek_normal",
        "binetflow_name": None,
        "binetflow_url": None,
        "exclude_external_attacker_ips": {"82.162.140.147"},
        "role": "normal_full_packets",
    },
    "scen11_rbot_trunc": {
        "scenario_id": 11,
        "botnet_dir": "CTU-Malware-Capture-Botnet-52",
        "family": "RBot",
        "date": "2011-08-18",
        "truncated_payloads": True,
        "pcap_name": "capture20110818-2.truncated.pcap",
        "pcap_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-52/capture20110818-2.truncated.pcap.bz2",
        "zeek_subdir": "zeek_full_truncated",
        "binetflow_name": "capture20110818-2.binetflow",
        "binetflow_url": f"{BASE_URL}/CTU-Malware-Capture-Botnet-52/detailed-bidirectional-flow-labels/capture20110818-2.binetflow",
        "role": "truncated_router_diagnostic",
    },
}


def _download(url: str, dst: Path) -> None:
    if dst.exists() and dst.stat().st_size > 0:
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + ".part")
    subprocess.run(
        ["curl.exe", "-fSL", "--retry", "3", "--max-time", "600", "-o", str(tmp), url],
        check=True,
    )
    tmp.replace(dst)


def _scen_dir(key: str) -> Path:
    if key.startswith("scen5_virut"):
        return DATA / "scen5_virut"
    if key.startswith("scen11_rbot"):
        return DATA / "scen11_rbot"
    return DATA / key


def fetch(keys: list[str]) -> None:
    for key in keys:
        cfg = SCENARIOS[key]
        base_dir = _scen_dir(key)
        base_dir.mkdir(parents=True, exist_ok=True)
        if cfg["binetflow_url"] and cfg["binetflow_name"]:
            _download(cfg["binetflow_url"], base_dir / cfg["binetflow_name"])
        pcap_path = base_dir / cfg["pcap_name"]
        if not pcap_path.exists():
            if cfg["pcap_url"].endswith(".bz2"):
                bz2_path = base_dir / (cfg["pcap_name"] + ".bz2")
                _download(cfg["pcap_url"], bz2_path)
                with bz2.open(bz2_path, "rb") as src, open(pcap_path, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
            else:
                _download(cfg["pcap_url"], pcap_path)
        zeek_dir = base_dir / cfg["zeek_subdir"]
        if not (zeek_dir / "conn.log").exists():
            trimmed = base_dir / (pcap_path.stem + ".trimmed.pcap")
            cic.trim_pcap(pcap_path, trimmed)
            cic.zeek(trimmed, zeek_dir)
            trimmed.unlink(missing_ok=True)


def parse_bf_ts(s: str) -> float:
    return datetime.strptime(s.strip(), "%Y/%m/%d %H:%M:%S.%f").replace(tzinfo=CTU_TZ).timestamp()


def bucket_label(raw: str) -> str:
    if "From-Botnet" in raw:
        return "Botnet"
    if "To-Botnet" in raw:
        return "To-Botnet"
    if "From-Normal" in raw or raw.startswith("flow=Normal"):
        return "Normal"
    if "To-Normal" in raw:
        return "To-Normal"
    return "Background"


def load_flows_with_ports(conn_log: Path, sensor: str) -> list[dict]:
    """Same sensor path as cic_ids2018.load_flows, keeping src_port/proto for 5-tuple label matching."""
    from src.ingestion.feature_extractor import FlowFeatureExtractor
    from src.ingestion.scan_detector import ThresholdRandomWalk
    from src.ingestion.zeek_parser import build_messages_from_conn_log

    extractor, trw = FlowFeatureExtractor(), ThresholdRandomWalk()
    flows = []
    for m in build_messages_from_conn_log(conn_log, sensor, extractor, trw):
        flows.append({
            "ts": m["ts"],
            "proto": str(m["proto"]).lower(),
            "src_ip": m["src_ip"],
            "src_port": int(m["src_port"]),
            "dst_ip": m["dst_ip"],
            "dst_port": int(m["dst_port"]),
            "features": m["features"],
            "detections": m.get("detections", []),
        })
    return flows


def _flow_key(flow: dict) -> tuple:
    proto = flow["proto"]
    if proto == "icmp":
        return (proto, flow["src_ip"], flow["dst_ip"])
    return (proto, flow["src_ip"], flow["src_port"], flow["dst_ip"], flow["dst_port"])


def load_binetflow_index(bf_path: Path, needed_keys: set[tuple] | None = None) -> tuple[dict, Counter]:
    idx: dict[tuple, list[tuple[float, float, str]]] = defaultdict(list)
    counts: Counter = Counter()
    with open(bf_path, newline="", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            b = bucket_label(row["Label"])
            counts[b] += 1
            proto = row["Proto"].strip().lower()
            sa, da = row["SrcAddr"].strip(), row["DstAddr"].strip()
            if proto == "icmp":
                k1, k2 = (proto, sa, da), (proto, da, sa)
            else:
                sp = int(row["Sport"], 0) if row["Sport"].strip() else -1
                dp = int(row["Dport"], 0) if row["Dport"].strip() else -1
                k1, k2 = (proto, sa, sp, da, dp), (proto, da, dp, sa, sp)
            if needed_keys is not None and k1 not in needed_keys and k2 not in needed_keys:
                continue
            start = parse_bf_ts(row["StartTime"])
            dur = float(row["Dur"] or 0.0)
            rec = (start, start + max(dur, 0.0), b)
            if needed_keys is None or k1 in needed_keys:
                idx[k1].append(rec)
            if k2 != k1 and (needed_keys is None or k2 in needed_keys):
                idx[k2].append(rec)
    return idx, counts


def match_flow_label(flow: dict, bf_idx: dict) -> str:
    cands = bf_idx.get(_flow_key(flow))
    if not cands:
        return "Unmatched"
    ts = flow["ts"]
    in_win = [c for c in cands if (c[0] - TIME_SLACK_S) <= ts <= (c[1] + TIME_SLACK_S)]
    if not in_win:
        return "Time_mismatch"
    buckets = {c[2] for c in in_win}
    if "Botnet" in buckets and "Normal" in buckets:
        return "Ambiguous_label"
    best = min(in_win, key=lambda c: abs(c[0] - ts))
    return best[2]


def dns_http_partition(sub: list[dict], threshold: float) -> dict:
    def _cut(rows: list[dict]) -> dict:
        return cic.rate(sum(f["score"] >= threshold for f in rows), len(rows))

    dns = [f for f in sub if f["features"]["service"] == "dns"]
    http = [f for f in sub if f["features"]["service"] == "http"]
    dns_http = [f for f in sub if f["features"]["service"] in ("dns", "http")]
    other = [f for f in sub if f["features"]["service"] not in ("dns", "http")]
    return {
        "dns_or_http": _cut(dns_http),
        "dns": _cut(dns),
        "http": _cut(http),
        "non_dns_http": _cut(other),
    }


def shap_missed_botnet(bundle, missed_flows: list[dict], sample_n: int = SHAP_SAMPLE_PER_SCENARIO) -> dict:
    import numpy as np

    if not missed_flows:
        return {"sampled_flows": 0}
    if len(missed_flows) > sample_n:
        rng = np.random.default_rng(42)
        idx = np.sort(rng.choice(len(missed_flows), size=sample_n, replace=False))
        sample = [missed_flows[int(i)] for i in idx]
    else:
        sample = missed_flows

    X = bundle.transform([f["features"] for f in sample])
    # -contrib on benign class: positive pushes toward attack, negative pushes toward Normal
    contrib = -bundle.contributions(X)[:, bundle.benign_idx, :-1]
    mean_abs = np.abs(contrib).mean(axis=0)
    mean_signed = contrib.mean(axis=0)
    order_abs = np.argsort(-mean_abs)

    top_abs = []
    for i in order_abs[:8]:
        fname = bundle.feature_names[int(i)]
        row_info = {
            "feature": fname,
            "mean_abs_shap": round(float(mean_abs[i]), 4),
            "mean_signed_shap_toward_attack": round(float(mean_signed[i]), 4),
        }
        vals = [f["features"][fname] for f in sample]
        if fname in bundle.categorical:
            row_info["top_values"] = dict(Counter(str(v) for v in vals).most_common(4))
        else:
            arr = np.asarray(vals, dtype=float)
            row_info["raw_p50"] = round(float(np.median(arr)), 3)
            row_info["raw_p90"] = round(float(np.percentile(arr, 90)), 3)
        top_abs.append(row_info)

    return {
        "total_missed_flows": len(missed_flows),
        "sampled_flows": len(sample),
        "mean_attack_score": round(float(np.mean([f["score"] for f in sample])), 4),
        "top_mean_abs_shap_features": top_abs,
    }


def evaluate(version: str) -> dict:
    import numpy as np

    bundle = cic.load_models(version)["release"]
    scen_results = {}
    agg_botnet_primary: dict[str, list[dict]] = {}
    agg_normal_groups: dict[str, list[dict]] = {}
    missed_by_family: dict[str, list[dict]] = defaultdict(list)

    for key, cfg in SCENARIOS.items():
        base_dir = _scen_dir(key)
        conn_log = base_dir / cfg["zeek_subdir"] / "conn.log"
        if not conn_log.exists():
            continue

        flows = load_flows_with_ports(conn_log, f"ctu13-{key}")
        for i in range(0, len(flows), 50000):
            chunk = flows[i:i + 50000]
            proba = bundle.predict_proba(bundle.transform([f["features"] for f in chunk]))
            scores = bundle.attack_score(proba)
            types = bundle.attack_type(proba)
            for f, s, k in zip(chunk, scores, types):
                f["score"] = float(s)
                f["pred_type"] = bundle.class_names[int(k)]

        excluded = Counter()
        botnet_flows, normal_flows = [], []
        bf_counts = {}
        if cfg["binetflow_name"]:
            needed_keys = {_flow_key(f) for f in flows}
            bf_idx, raw_counts = load_binetflow_index(base_dir / cfg["binetflow_name"], needed_keys=needed_keys)
            bf_counts = dict(raw_counts)
            for f in flows:
                lab = match_flow_label(f, bf_idx)
                if lab == "Botnet":
                    botnet_flows.append(f)
                elif lab == "Normal":
                    normal_flows.append(f)
                else:
                    excluded[lab] += 1
        else:
            attacker_ips = cfg.get("exclude_external_attacker_ips", set())
            for f in flows:
                if f["src_ip"] in attacker_ips or f["dst_ip"] in attacker_ips:
                    excluded["documented_external_rdp_attack"] += 1
                else:
                    normal_flows.append(f)

        def summarise_subset(sub: list[dict], include_shap: bool = False) -> dict | None:
            if not sub:
                return None
            sc = np.array([f["score"] for f in sub])
            hits = sc >= bundle.threshold
            typed = dict(Counter(f["pred_type"] for f, h in zip(sub, hits) if h).most_common(5))
            svc = cic.service_shares([{"service": f["features"]["service"]} for f in sub], top=6)
            proto_mix = dict(Counter(f["proto"] for f in sub).most_common(4))
            zero_stubs = sum(f["features"]["spkts"] == 0 and f["features"]["dpkts"] == 0 for f in sub)
            nz_sub = [f for f in sub if f["features"]["spkts"] > 0 or f["features"]["dpkts"] > 0]
            nz_hits = sum(f["score"] >= bundle.threshold for f in nz_sub)
            res = {
                **cic.rate(int(hits.sum()), len(sub)),
                "zero_packet_oth_stubs": zero_stubs,
                "nonzero_packet_subset": cic.rate(nz_hits, len(nz_sub)),
                "alerts_typed_as": typed,
                "hits_by_service": dict(Counter(f["features"]["service"] for f, h in zip(sub, hits) if h).most_common(6)),
                "misses_by_service": dict(Counter(f["features"]["service"] for f, h in zip(sub, hits) if not h).most_common(6)),
                "hits_by_state": dict(Counter(f["features"]["state"] for f, h in zip(sub, hits) if h).most_common(6)),
                "dns_http_vs_other": dns_http_partition(sub, bundle.threshold),
                "attack_score_quantiles": {f"p{q}": round(float(np.percentile(sc, q)), 4) for q in (50, 90, 99, 100)},
                "service_mix": svc,
                "proto_mix": proto_mix,
                "trw_scan_detections": sum(len(f["detections"]) for f in sub),
            }
            if include_shap:
                missed = [f for f, h in zip(sub, hits) if not h]
                res["missed_botnet_shap"] = shap_missed_botnet(bundle, missed)
            return res

        bot_summary = summarise_subset(botnet_flows, include_shap=True)
        norm_summary = summarise_subset(normal_flows, include_shap=False)
        zero_all = sum(f["features"]["spkts"] == 0 and f["features"]["dpkts"] == 0 for f in flows)
        scen_results[key] = {
            "scenario_id": cfg["scenario_id"],
            "family": cfg["family"],
            "date": cfg["date"],
            "truncated_payloads": cfg["truncated_payloads"],
            "role": cfg["role"],
            "zeek_total_flows": len(flows),
            "zeek_zero_packet_oth_stubs": zero_all,
            "binetflow_bucket_counts": bf_counts,
            "excluded_counts": dict(excluded),
            "botnet": bot_summary,
            "normal": norm_summary,
        }

        if cfg["role"] == "botnet_full_packets" and botnet_flows:
            agg_botnet_primary[key] = botnet_flows
            missed_by_family[cfg["family"]].extend(f for f in botnet_flows if f["score"] < bundle.threshold)
        if normal_flows:
            agg_normal_groups[key] = normal_flows

    all_botnet = [f for rows in agg_botnet_primary.values() for f in rows]
    all_normal = [f for rows in agg_normal_groups.values() for f in rows]
    trunc_normal_nz = [
        f for k, rows in agg_normal_groups.items() if SCENARIOS[k]["truncated_payloads"]
        for f in rows if f["features"]["spkts"] > 0 or f["features"]["dpkts"] > 0
    ]
    untrunc_normal = [f for k, rows in agg_normal_groups.items() if not SCENARIOS[k]["truncated_payloads"] for f in rows]

    def agg_block(sub: list[dict]) -> dict | None:
        if not sub:
            return None
        sc = np.array([f["score"] for f in sub])
        hits = sc >= bundle.threshold
        return {
            **cic.rate(int(hits.sum()), len(sub)),
            "dns_http_vs_other": dns_http_partition(sub, bundle.threshold),
            "attack_score_quantiles": {f"p{q}": round(float(np.percentile(sc, q)), 4) for q in (50, 90, 99, 100)},
            "alerts_typed_as": dict(Counter(f["pred_type"] for f, h in zip(sub, hits) if h).most_common(5)),
        }

    all_missed = [f for rows in missed_by_family.values() for f in rows]
    return {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_version": version,
        "threshold": float(bundle.threshold),
        "zeek_image": cic.ZEEK_IMAGE,
        "dataset": {
            "name": "CTU-13 (Stratosphere Laboratory, CTU University, Prague)",
            "url": "https://www.stratosphereips.org/datasets-ctu13",
            "capture_year": 2011,
        },
        "label_policy": (
            "From-Botnet -> Botnet (attack); From-Normal / flow=Normal -> Normal (benign); "
            "Background, To-Botnet, To-Normal, and unmatched flows are excluded from scoring "
            "and documented in excluded_counts. Only untruncated full-packet botnet captures "
            "(Scenarios 1 Neris, 3 RBot, 5 Virut; 0 zero-packet stubs, full Zeek DPI) feed "
            "botnet_detection_primary; Scenario 9 pre-infection normal-capture provides "
            "untruncated Normal flows; payload-truncated router captures (Scenarios 5 and 11) "
            "are reported separately as diagnostics because Zeek emits 34-63% zero-packet OTH "
            "stubs and sets service='-' across 100% of flows."
        ),
        "summary": {
            "botnet_detection_primary_untruncated": agg_block(all_botnet),
            "normal_fpr_untruncated_scen9": agg_block(untrunc_normal),
            "normal_fpr_truncated_nonzero_pkts": agg_block(trunc_normal_nz),
            "normal_fpr_all_raw": agg_block(all_normal),
        },
        "overall_missed_botnet_shap": shap_missed_botnet(bundle, all_missed),
        "scenarios": scen_results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("fetch", "evaluate"))
    ap.add_argument("--scenarios", nargs="*", default=list(SCENARIOS), choices=list(SCENARIOS))
    ap.add_argument("--version", default="xgb-live-v2.1")
    args = ap.parse_args()
    if args.command == "fetch":
        fetch(args.scenarios)
        return 0
    report = evaluate(args.version)
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"== {args.version} (threshold {report['threshold']:.4f})")
    print("summary:", json.dumps(
        {k: (v["hits"], v["flows"], round(v["rate"], 6)) for k, v in report["summary"].items() if v}
    ))
    for k, s in report["scenarios"].items():
        b = s["botnet"]
        n = s["normal"]
        b_str = f"bot {b['hits']}/{b['flows']} ({b['rate']:.4f}) p99={b['attack_score_quantiles']['p99']}" if b else "bot -"
        n_str = f"norm {n['hits']}/{n['flows']} ({n['rate']:.4f})" if n else "norm -"
        print(f"  {k:20s} {b_str:42s} | {n_str} | excl={s['excluded_counts']}")
    print("overall missed SHAP top:", report["overall_missed_botnet_shap"]["top_mean_abs_shap_features"][:5])
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
