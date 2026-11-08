"""
Cross-dataset evaluation: the served model on CSE-CIC-IDS2018, through Zeek.

    python scripts/cic_ids2018.py fetch          # host with docker: download, trim, Zeek
    python scripts/cic_ids2018.py evaluate       # label + score -> results/cic_ids2018.json

Why this dataset, and why this way
----------------------------------
Every other number in this repository is either UNSW-NB15 (one 2015
testbed) or a lab on this machine. CSE-CIC-IDS2018 (Sharafaldin, Habibi
Lashkari & Ghorbani, ICISSP 2018; CIC and AWS) is an independent, labelled
corpus from a different network, built by different people with different
tools three years later. It publishes raw pcaps, so its traffic goes
through exactly what the sensor runs: real Zeek (zeek/zeek:9.0.1), the
repository's conn.log parser and FlowFeatureExtractor, and the served
release's bundle. Nothing is re-implemented or mapped by hand.

The data is a public S3 bucket (s3://cse-cic-ids2018, no account needed).
Each day's pcaps are one ZIP of 36-50 GB; HTTP range requests read the
ZIP's index and only the members needed (the attack victims and a few
ordinary hosts), about 1.3 GB in all.

Ground truth
------------
The dataset's own labelled flows come from CICFlowMeter and carry no IP
addresses, so they cannot be joined to Zeek's flows directly. Instead,
following the re-analyses of CIC datasets (Engelen, Rimmer & Joosen 2021;
Liu, Engelen, Lynar, Essam & Joosen 2022):
  * the published schedule names each attack's attacker and victim
    (SCHEDULE_SOURCE); a flow is an attack iff it runs from an attack's
    attacker to that day's victim,
  * the labelled CSV gives each attack's time window and port, used to
    tell apart attacks by one attacker on one day (the web attacks), and to
    check that each documented attacker really dominates its window in the
    capture. The CSV clock is UTC-4, and some CSVs write a 12-hour clock
    without AM/PM (the schedule's 14:01 SSH brute force reads 02:01), so
    hours before 08:00 are read as afternoon,
  * a source that dominates a window but is documented for no attack is
    reported and left out of both counts: neither label is safe for it.
Everything else is benign: the victims' other traffic, and the ordinary
hosts captured the same days (Windows hosts on the dataset's network, with
no part in any attack).

Writes results/cic_ids2018.json.
"""
from __future__ import annotations

import argparse
import csv
import http.client
import io
import json
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

DATA = ROOT / "data" / "cic2018"
OUT = ROOT / "results" / "cic_ids2018.json"
BUCKET = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/"
ZEEK_IMAGE = "zeek/zeek:9.0.1"
CSV_UTC_OFFSET = timedelta(hours=4)   # labelled CSV clock is UTC-4
WINDOW_SLACK = timedelta(minutes=2)
ATTACKER_MIN_FLOWS, ATTACKER_MIN_SHARE = 10, 0.10
RETRIES = 10
DEVELOPMENT_DAY = "Thursday-15-02-2018"  # where the TLS artefact was diagnosed
WORKDAY_START_HOUR = 8

ORDINARY_HOSTS = ["172.31.64.100", "172.31.64.101", "172.31.64.103", "172.31.64.104"]
DAYS = {
    "Wednesday-14-02-2018": {"victim": "172.31.69.25", "members": ["UCAP172.31.69.25"],
                             "benign_hosts": ["172.31.64.100", "172.31.64.101", "172.31.64.103", "172.31.64.104"]},
    "Thursday-15-02-2018": {"victim": "172.31.69.25", "members": ["UCAP172.31.69.25"],
                            "benign_hosts": ["172.31.64.100", "172.31.64.101", "172.31.64.103", "172.31.64.104"]},
    "Friday-16-02-2018": {"victim": "172.31.69.25",
                          "members": ["UCAP172.31.69.25-part1.pcap", "UCAP172.31.69.25-part2.pcap"],
                          "benign_hosts": []},
    "Thursday-22-02-2018": {"victim": "172.31.69.28", "members": ["UCAP172.31.69.28"], "benign_hosts": []},
    "Friday-23-02-2018": {"victim": "172.31.69.28", "members": ["UCAP172.31.69.28"], "benign_hosts": []},
}
# The attacker of each attack, from the dataset's published schedule (public
# IPs of the attacker instances). Ground truth uses these; the capture is
# only used to check that each one dominates its labelled window.
SCHEDULE_SOURCE = "https://www.unb.ca/cic/datasets/ids-2018.html (Table 2)"
DOCUMENTED_ATTACKERS = {
    "FTP-BruteForce": {"18.221.219.4"},
    "SSH-Bruteforce": {"13.58.98.64"},
    "DoS attacks-GoldenEye": {"18.219.211.138"},
    "DoS attacks-Slowloris": {"18.217.165.70"},
    "DoS attacks-SlowHTTPTest": {"13.59.126.31"},
    "DoS attacks-Hulk": {"18.219.193.20"},
    "Brute Force -Web": {"18.218.115.60"},
    "Brute Force -XSS": {"18.218.115.60"},
    "SQL Injection": {"18.218.115.60"},
}
# Each attack's start and end, local time (UTC-4), from the same table. The
# CSV's labels mostly agree, but a few strays stretch some labels over hours
# (SQL Injection's 34 rows on 22-02 span 11:09-16:27), which would make one
# attacker's three web attacks overlap. The schedule decides; the CSV's own
# windows are reported next to it.
SCHEDULE = {
    "Wednesday-14-02-2018": {"FTP-BruteForce": ("10:32", "12:09"), "SSH-Bruteforce": ("14:01", "15:31")},
    "Thursday-15-02-2018": {"DoS attacks-GoldenEye": ("09:26", "10:09"), "DoS attacks-Slowloris": ("10:59", "11:40")},
    "Friday-16-02-2018": {"DoS attacks-SlowHTTPTest": ("10:12", "11:08"), "DoS attacks-Hulk": ("13:45", "14:19")},
    "Thursday-22-02-2018": {"Brute Force -Web": ("10:17", "11:24"), "Brute Force -XSS": ("13:50", "14:29"),
                            "SQL Injection": ("16:15", "16:29")},
    "Friday-23-02-2018": {"Brute Force -Web": ("10:03", "11:03"), "Brute Force -XSS": ("13:00", "14:10"),
                          "SQL Injection": ("15:05", "15:18")},
}
# The UNSW-NB15 family each attack would fall under, where one exists.
NEAREST_UNSW_FAMILY = {"DoS": "DoS", "Web": "Exploits", "XSS": "Exploits", "SQL": "Exploits"}


# ─── fetching (stdlib only; runs on the docker host) ─────────────────────────

class RangeFile:
    """Read-only, seekable view of an HTTP object via Range requests."""

    def __init__(self, url: str, chunk: int = 8 << 20):
        self.url, self.pos, self.chunk = url, 0, chunk
        with urllib.request.urlopen(urllib.request.Request(url, method="HEAD")) as r:
            self.size = int(r.headers["Content-Length"])

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, off: int, whence: int = 0) -> int:
        self.pos = off if whence == 0 else (self.pos + off if whence == 1 else self.size + off)
        return self.pos

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = self.size - self.pos
        if n == 0 or self.pos >= self.size:
            return b""
        end = min(self.pos + n, self.size) - 1
        req = urllib.request.Request(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
        for attempt in range(RETRIES):  # long downloads meet dropped connections; a range is safe to retry
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    data = r.read()
                break
            except (http.client.IncompleteRead, urllib.error.URLError, TimeoutError, ConnectionError):
                if attempt == RETRIES - 1:
                    raise
                time.sleep(min(60, 2 ** attempt))  # rides out a few minutes of outage
        self.pos += len(data)
        return data


def s3_url(key: str) -> str:
    return BUCKET + urllib.parse.quote(key)


def trim_pcap(src: Path, dst: Path) -> int:
    """Copy a classic pcap without a truncated final record (some published
    captures end mid-packet, which makes Zeek stop and drop open flows)."""
    with open(src, "rb") as f:
        if f.read(4) == PCAPNG_MAGIC:
            return trim_pcapng(src, dst)
    kept = 0
    with open(src, "rb") as f, open(dst, "wb") as g:
        header = f.read(24)
        endian = "<" if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        g.write(header)
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            incl = struct.unpack(endian + "IIII", rec)[2]
            data = f.read(incl)
            if len(data) < incl:
                break
            g.write(rec + data)
            kept += 1
    return kept


PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def trim_pcapng(src: Path, dst: Path) -> int:
    """pcapng version of trim_pcap: copy whole blocks (type, length, body,
    length), stopping at the first incomplete one. Byte order comes from the
    section header's byte-order magic. Returns the number of blocks kept."""
    kept = 0
    with open(src, "rb") as f, open(dst, "wb") as g:
        head = f.read(12)
        endian = "<" if head[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        f.seek(0)
        while True:
            pre = f.read(8)
            if len(pre) < 8:
                break
            length = struct.unpack(endian + "I", pre[4:8])[0]
            if length < 12 or length % 4:
                break  # not a valid block: treat as truncation
            rest = f.read(length - 8)
            if len(rest) < length - 8:
                break
            g.write(pre + rest)
            kept += 1
    return kept


def csv_time(stamp: str, utc_offset: timedelta = CSV_UTC_OFFSET) -> datetime:
    """A CICFlowMeter timestamp as UTC. Some of the dataset's CSVs write a
    12-hour clock without AM/PM (the documented 14:01 SSH brute force reads
    02:01). Captures run from about 08:00 local, so an hour before
    WORKDAY_START_HOUR is an afternoon hour."""
    ts = datetime.strptime(stamp, "%d/%m/%Y %H:%M:%S")
    if ts.hour < WORKDAY_START_HOUR:
        ts += timedelta(hours=12)
    return ts.replace(tzinfo=timezone.utc) + utc_offset


def parse_label_windows(lines, utc_offset: timedelta = CSV_UTC_OFFSET) -> dict[str, dict]:
    """Attack label -> UTC time window and target ports, from a CICFlowMeter
    CSV (header row, repeated header rows tolerated). The window spans the
    1st-99th percentile of the label's timestamps, so a few stray labels
    cannot stretch it over hours of unrelated traffic."""
    reader = csv.reader(lines)
    header = next(reader)
    i_port, i_ts, i_label = header.index("Dst Port"), header.index("Timestamp"), header.index("Label")
    times: dict[str, list[float]] = defaultdict(list)
    ports: dict[str, Counter] = defaultdict(Counter)
    for row in reader:
        if len(row) <= i_label or row[i_label] in ("Label", "Benign"):
            continue
        label = row[i_label]
        times[label].append(csv_time(row[i_ts], utc_offset).timestamp())
        ports[label][int(row[i_port])] += 1
    out = {}
    for label, ts in times.items():
        ts.sort()
        lo, hi = ts[int(0.01 * (len(ts) - 1))], ts[int(round(0.99 * (len(ts) - 1)))]
        out[label] = {"start": lo, "end": hi,
                      "ports": [p for p, n in ports[label].most_common() if n >= 0.01 * len(ts)],
                      "csv_flows": len(ts)}
    return out


def zeek(pcap: Path, out_dir: Path) -> Path:
    """Zeek into a temporary directory, renamed to out_dir only on success, so
    an interrupted or failed run never leaves a partial conn.log that a later
    fetch would take as finished."""
    tmp = out_dir.with_name(out_dir.name + ".partial")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    done = subprocess.run(["docker", "run", "--rm", "-v", f"{pcap.parent.resolve()}:/d",
                           "-w", f"/d/{tmp.name}", ZEEK_IMAGE, "zeek", "-C", "-r", f"/d/{pcap.name}"],
                          text=True, capture_output=True)
    if done.returncode != 0 or not (tmp / "conn.log").exists():
        raise SystemExit(f"zeek failed on {pcap.name}: {done.stderr.strip()[-500:]}")
    shutil.rmtree(out_dir, ignore_errors=True)
    tmp.rename(out_dir)
    return out_dir / "conn.log"


def fetch(days: list[str], all_hosts: bool = False) -> None:
    """Victims and the day's ordinary hosts; with all_hosts, the four
    ORDINARY_HOSTS on every day (scripts/cic_site_adaptation.py needs them on
    its test days too, where this evaluation does not use them)."""
    for day in days:
        cfg, d = DAYS[day], DATA / day
        d.mkdir(parents=True, exist_ok=True)
        z = zipfile.ZipFile(RangeFile(s3_url(f"Original Network Traffic and Log data/{day}/pcap.zip")))
        hosts = sorted(set(cfg["benign_hosts"]) | (set(ORDINARY_HOSTS) if all_hosts else set()))
        members = [("victim", m) for m in cfg["members"]] + [
            ("host", f"capEC2AMAZ-O4EL3NG-{h}") for h in hosts]
        for role, member in members:
            stem = f"{role}-{member.replace('.pcap', '')}"
            if (d / stem / "conn.log").exists():
                continue
            raw = d / f"{stem}.raw"
            print(f"[{day}] fetching {member} ...", flush=True)
            with z.open(f"pcap/{member}") as src, open(raw, "wb") as dst:
                shutil.copyfileobj(src, dst, 8 << 20)
            pcap = d / f"{stem}.pcap"
            print(f"[{day}] {member}: {trim_pcap(raw, pcap):,} packets", flush=True)
            raw.unlink()
            zeek(pcap, d / stem)
            pcap.unlink()  # conn.log is all that is needed
        if not (d / "windows.json").exists():
            key = f"Processed Traffic Data for ML Algorithms/{day}_TrafficForML_CICFlowMeter.csv"
            with urllib.request.urlopen(s3_url(key)) as r:
                windows = parse_label_windows(io.TextIOWrapper(r, encoding="utf-8", newline=""))
            (d / "windows.json").write_text(json.dumps(windows, indent=2), encoding="utf-8")
            print(f"[{day}] windows: {sorted(windows)}", flush=True)


# ─── labelling ───────────────────────────────────────────────────────────────

def find_attackers(rows, victim: str, windows: dict[str, dict]) -> dict[str, list[str]]:
    """Label -> sources that dominate the victim's traffic on the attack's
    ports inside its window."""
    slack = WINDOW_SLACK.total_seconds()
    per_label: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        if r["dst_ip"] != victim:
            continue
        for label, w in windows.items():
            if r["dst_port"] in w["ports"] and w["start"] - slack <= r["ts"] <= w["end"] + slack:
                per_label[label][r["src_ip"]] += 1
    out = {}
    for label in windows:
        c = per_label.get(label, Counter())
        total = sum(c.values())
        out[label] = sorted(s for s, n in c.items()
                            if n >= ATTACKER_MIN_FLOWS and n >= ATTACKER_MIN_SHARE * total)
    return out


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def schedule_windows(day: str, csv_windows: dict[str, dict]) -> dict[str, dict]:
    """The windows used for labelling: the published schedule's times, with
    the CSV's ports. Labels the schedule does not list keep the CSV window."""
    date = datetime.strptime(day.split("-", 1)[1], "%d-%m-%Y").replace(tzinfo=timezone.utc)
    out = {}
    for label, w in csv_windows.items():
        w = dict(w)
        if label in SCHEDULE.get(day, {}):
            start, end = SCHEDULE[day][label]
            for key, hhmm in (("start", start), ("end", end)):
                h, m = map(int, hhmm.split(":"))
                w[key] = (date + timedelta(hours=h, minutes=m) + CSV_UTC_OFFSET).timestamp()
            w["end"] += 59  # the schedule gives minutes; include the whole last minute
        out[label] = w
    return out


def confirm_attackers(windows: dict[str, dict], dominant: dict[str, list[str]]):
    """Ground truth from the published schedule, checked against the capture.
    Returns (label -> documented attackers, label -> whether every documented
    attacker dominates its window, dominant sources that are documented for
    no attack at all)."""
    documented = {lb: sorted(DOCUMENTED_ATTACKERS.get(lb, set())) for lb in windows}
    check = {lb: bool(documented[lb]) and set(documented[lb]) <= set(dominant.get(lb, [])) for lb in windows}
    all_documented = set().union(*DOCUMENTED_ATTACKERS.values())
    unconfirmed = {s for srcs in dominant.values() for s in srcs} - all_documented
    return documented, check, unconfirmed


def assign_label(row: dict, victim: str, windows: dict[str, dict], attackers: dict[str, list[str]]):
    """(label, inside_window) for an attack flow, None for a benign one."""
    if row["dst_ip"] != victim:
        return None
    labels = [lb for lb, srcs in attackers.items() if row["src_ip"] in srcs]
    if not labels:
        return None
    slack = WINDOW_SLACK.total_seconds()
    inside = [lb for lb in labels if windows[lb]["start"] - slack <= row["ts"] <= windows[lb]["end"] + slack]
    if inside:
        return inside[0], True

    def distance(lb):
        w = windows[lb]
        return min(abs(row["ts"] - w["start"]), abs(row["ts"] - w["end"]))
    return min(labels, key=distance), False


def is_internal(ip: str) -> bool:
    """RFC 1918 address: a host on the dataset's own network."""
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def nearest_unsw_family(label: str) -> str | None:
    return next((fam for key, fam in NEAREST_UNSW_FAMILY.items() if key in label), None)


# ─── scoring ─────────────────────────────────────────────────────────────────

def load_flows(conn_logs: list[Path], sensor: str) -> list[dict]:
    """The sensor's own path: one extractor and scan detector per capture
    point, files in order."""
    from src.ingestion.feature_extractor import FlowFeatureExtractor
    from src.ingestion.scan_detector import ThresholdRandomWalk
    from src.ingestion.zeek_parser import build_messages_from_conn_log

    extractor, trw = FlowFeatureExtractor(), ThresholdRandomWalk()
    flows = []
    for log in conn_logs:
        for m in build_messages_from_conn_log(log, sensor, extractor, trw):
            flows.append({"ts": m["ts"], "src_ip": m["src_ip"], "dst_ip": m["dst_ip"],
                          "dst_port": int(m["dst_port"]), "features": m["features"],
                          "detections": m.get("detections", [])})
    return flows


def rate(hits: int, n: int) -> dict:
    from src.leave_one_out import wilson_interval
    return {"flows": n, "hits": hits, "rate": hits / n if n else None, "rate_95ci": wilson_interval(hits, n)}


def load_models(version: str) -> dict:
    """The served release, and (if trained) the support-floor candidate
    (src/support_floor.py): same transform with its rare categorical values
    masked to unknown, its own booster and validation-chosen threshold."""
    import dataclasses

    import xgboost as xgb
    from inference.bundle import InferenceBundle

    release = InferenceBundle.load(ROOT / "models" / "bundles" / version)
    models = {"release": release}
    cand_dir = ROOT / "models" / "candidates" / "support_floor"
    if (cand_dir / "candidate.json").exists():
        spec = json.loads((cand_dir / "candidate.json").read_text(encoding="utf-8"))
        # The candidate was trained on one release's encoding and scaling; it
        # borrows that transform, so it is only scored next to that release.
        if (spec.get("source_bundle") != release.version
                or spec.get("source_model_sha256") != release.metadata.get("model_sha256")
                or spec.get("feature_names") != release.feature_names):
            print(f"skipping support-floor candidate: built on {spec.get('source_bundle')!r}, "
                  f"not {release.version!r}", flush=True)
            return models
        booster = xgb.Booster()
        booster.load_model(str(cand_dir / "model.ubj"))
        cand = dataclasses.replace(release, booster=booster, categorical=spec["categorical"],
                                   threshold=float(spec["threshold"]), best_iteration=int(spec["best_iteration"]),
                                   version="support-floor-candidate")
        cand._validate()
        models["support_floor_candidate"] = cand
    return models


def service_shares(flows: list[dict], top: int = 6) -> dict[str, float]:
    counts = Counter(f.get("service") for f in flows)
    return {k: n / len(flows) for k, n in counts.most_common(top)} if flows else {}


def summarise_model(name: str, attack_rows: dict, benign_groups: dict, threshold: float) -> dict:
    import numpy as np

    def alerts(rows):
        return np.array([f["score"][name] for f in rows]) >= threshold if rows else np.zeros(0, dtype=bool)

    attacks = {}
    for label, rows in sorted(attack_rows.items()):
        a = alerts(rows)
        sc = np.array([f["score"][name] for f in rows])
        attacks[label] = {
            "nearest_unsw_family": nearest_unsw_family(label),
            **rate(int(a.sum()), len(rows)),
            "alerts_typed_as": dict(Counter(f["type"][name] for f, x in zip(rows, a) if x).most_common()),
            "attack_score_quantiles": {f"p{q}": round(float(np.percentile(sc, q)), 4) for q in (50, 90, 99, 100)},
        }
    benign = {}
    for group, rows in sorted(benign_groups.items()):
        a = alerts(rows)
        benign[group] = {**rate(int(a.sum()), len(rows)),
                         "alerts_typed_as": dict(Counter(f["type"][name] for f, x in zip(rows, a) if x).most_common(4))}

    def pooled(groups):
        return rate(sum(benign[g]["hits"] for g in groups), sum(benign[g]["flows"] for g in groups))
    in_scope = [v for v in attacks.values() if v["nearest_unsw_family"]]
    return {
        "threshold": threshold,
        "summary": {
            "attack_detection": rate(sum(v["hits"] for v in attacks.values()), sum(v["flows"] for v in attacks.values())),
            "in_scope_attack_detection": rate(sum(v["hits"] for v in in_scope), sum(v["flows"] for v in in_scope)),
            # Thursday's hosts are where the TLS artefact was found (development);
            # the other days' hosts were not looked at before the candidate's rule was fixed.
            "ordinary_hosts_fpr_development": pooled([g for g in benign if g.startswith("ordinary host")
                                                      and DEVELOPMENT_DAY in g]),
            "ordinary_hosts_fpr_confirmation": pooled([g for g in benign if g.startswith("ordinary host")
                                                       and DEVELOPMENT_DAY not in g]),
            "victims_other_traffic_fpr": pooled([g for g in benign if g.startswith("victim")]),
        },
        # What the false alerts on ordinary hosts are, by Zeek service.
        "ordinary_host_alerts_by_service": service_shares(
            [f for g, rows in benign_groups.items() if g.startswith("ordinary host")
             for f, x in zip(rows, alerts(rows)) if x]),
        "attacks": attacks,
        "benign": benign,
    }


def evaluate(version: str) -> dict:
    import numpy as np

    models = load_models(version)

    def score(flows):
        for name, m in models.items():
            if not flows:
                continue
            proba = m.predict_proba(m.transform([f["features"] for f in flows]))
            for f, s, k in zip(flows, m.attack_score(proba), m.attack_type(proba)):
                f.setdefault("score", {})[name] = float(s)
                f.setdefault("type", {})[name] = m.class_names[k]
        for f in flows:  # keep only what the report reads: ~2M flows must fit in memory
            feats = f.pop("features")
            f["state"], f["service"] = feats.get("state"), feats.get("service")

    report_days, attack_rows, benign_groups = {}, defaultdict(list), defaultdict(list)
    found_attackers, trw = set(), {}
    for day, cfg in DAYS.items():
        d = DATA / day
        if not (d / "windows.json").exists():
            continue
        csv_windows = json.loads((d / "windows.json").read_text(encoding="utf-8"))
        windows = schedule_windows(day, csv_windows)
        victim = load_flows([d / f"victim-{m.replace('.pcap', '')}" / "conn.log" for m in cfg["members"]],
                            f"cic-{day}-victim")
        dominant = find_attackers(victim, cfg["victim"], windows)
        attackers, check, unconfirmed = confirm_attackers(windows, dominant)
        found_attackers.update(s for srcs in attackers.values() for s in srcs)
        score(victim)
        outside, excluded = Counter(), 0
        for f in victim:
            lab = assign_label(f, cfg["victim"], windows, attackers)
            if lab:
                attack_rows[lab[0]].append(f)
                outside[lab[0]] += not lab[1]
            elif f["dst_ip"] == cfg["victim"] and f["src_ip"] in unconfirmed:
                excluded += 1  # dominates a window but is not a documented attacker: neither label is safe
            else:
                benign_groups[f"victim {cfg['victim']} ({day}), other traffic"].append(f)
        for h in cfg["benign_hosts"]:
            host = load_flows([d / f"host-capEC2AMAZ-O4EL3NG-{h}" / "conn.log"], f"cic-{day}-{h}")
            score(host)
            benign_groups[f"ordinary host {h} ({day})"].extend(host)
            dets = [x for f in host for x in f["detections"]]
            trw[f"{h} ({day})"] = {"detections": len(dets),
                                   "from_internal_sources": sum(is_internal(x["src_ip"]) for x in dets)}
        report_days[day] = {"victim": cfg["victim"], "victim_flows": len(victim),
                            "windows_utc": {lb: {"schedule": [iso(w["start"]), iso(w["end"])],
                                                 "csv_labels_p1_p99": [iso(csv_windows[lb]["start"]),
                                                                       iso(csv_windows[lb]["end"])],
                                                 "ports": w["ports"], "csv_flows": w["csv_flows"]}
                                            for lb, w in windows.items()},
                            "documented_attackers": attackers,
                            "documented_attacker_dominates_its_window": check,
                            "undocumented_dominant_sources": sorted(unconfirmed),
                            "flows_excluded_from_undocumented_sources": excluded,
                            "attack_flows_outside_labelled_window": dict(outside)}

    attack_profile = {label: {"flows": len(rows),
                              "argus_state": dict(Counter(f["state"] for f in rows).most_common(5)),
                              "service": dict(Counter(f["service"] for f in rows).most_common(3)),
                              "scan_test_detections": sum(len(f["detections"]) for f in rows)}
                      for label, rows in sorted(attack_rows.items())}
    host_flows = [f for g, rows in benign_groups.items() if g.startswith("ordinary host") for f in rows]
    service_mix = Counter(f["service"] for f in host_flows)
    return {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_version": version,
        "zeek_image": ZEEK_IMAGE,
        "ground_truth": ("attack iff from an attack's documented attacker (published schedule) to that day's "
                         "victim. Label: the attack whose published window (local time, UTC-4) contains the "
                         f"flow's start, with {int(WINDOW_SLACK.total_seconds())} s slack either side; a flow "
                         "from that attacker outside every window takes the nearest window's label (counted in "
                         "attack_flows_outside_labelled_window). The CSV's labels (clock UTC-4; 12-hour hours "
                         "before 08 read as afternoon) give ports and are used only to check that each "
                         "documented attacker dominates its window; both windows are reported per day."),
        "attackers_used": sorted(found_attackers),
        "schedule_source": SCHEDULE_SOURCE,
        "development_day": DEVELOPMENT_DAY,
        "models": {name: summarise_model(name, attack_rows, benign_groups, m.threshold)
                   for name, m in models.items()},
        "attack_profile": attack_profile,
        "ordinary_hosts_service_mix": {k: v / max(len(host_flows), 1) for k, v in service_mix.most_common(6)},
        "scan_test_on_ordinary_hosts": trw,
        "days": report_days,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=("fetch", "evaluate"))
    ap.add_argument("--days", nargs="*", default=list(DAYS), choices=list(DAYS))
    ap.add_argument("--all-hosts", action="store_true",
                    help="fetch the four ordinary hosts on every day (for scripts/cic_site_adaptation.py)")
    ap.add_argument("--version", default="xgb-live-v2.1")
    args = ap.parse_args()
    if args.command == "fetch":
        fetch(args.days, all_hosts=args.all_hosts)
        return 0
    report = evaluate(args.version)
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name, m in report["models"].items():
        print(f"== {name} (threshold {m['threshold']:.4f})")
        print(json.dumps({k: (v["hits"], v["flows"], v["rate"]) for k, v in m["summary"].items()}))
        for label, v in m["attacks"].items():
            print(f"   {label:28s} {v['flows']:>8,} flows  detected {v['rate']:.4f}")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
