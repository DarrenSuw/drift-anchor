"""
Real Zeek on real packets: how does the served model see lab traffic?

    python scripts/zeek_lab.py                       # bundle xgb-live-v2.1
    python scripts/zeek_lab.py --keep                # leave pcaps/logs in data/lab/

Everything runs in throwaway containers on a private Docker network, from
pinned official images only (python, alpine, zeek/zeek):

  1. A server (python http.server with a few files, plus sshd with a random
     per-run password), and tcpdump capturing in the server's own network
     namespace — so the capture sees exactly the traffic a sensor in front
     of that host would see.
  2. Phases, each captured to its own pcap from a fresh client container, so
     its flows are labelled by construction:
       baseline        benign web fetches (index, a 2 MB file, small files, 404s)
       benign          the same mix again, later: an independent benign window
       scan            nmap SYN scan of ports 1-1024, then a version probe of
                       the open port (Reconnaissance in UNSW-NB15 terms)
       web_scan        nikto web vulnerability scan, 90 s (Reconnaissance /
                       Fuzzers / Exploits territory)
       http_flood      ab, 2,000 requests at concurrency 50 (DoS territory)
       ssh_bruteforce  hydra, 120 wrong passwords over SSH (the real password
                       is random per run and not in the list); UNSW-NB15 has no
                       brute-force class, so this is out of the training scope
  3. Zeek reads each pcap and writes conn.log.
  4. The repo's own parser and FlowFeatureExtractor turn conn.log into
     FLOW_FEATURES_V1 messages — the code the sensor runs — and the release's
     bundle scores them offline, which is what the cloud scorer computes
     (tests/test_bundle_parity.py, and every deploy's smoke test, hold that).
  5. Drift, two ways, with the drift job's own PSI code: against the
     bundle's training reference, and against a site reference built from
     the baseline phase (inference.drift.site_reference).

Writes results/zeek_lab.json. This is a check on lab flows from one host
pair, not an evaluation: the evaluation numbers are in results/EVALUATION.md.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from src.config import DATA_DIR, RESULTS_DIR  # noqa: E402
from src.ingestion.feature_extractor import FlowFeatureExtractor  # noqa: E402
from src.ingestion.zeek_parser import build_messages_from_conn_log  # noqa: E402
from inference.bundle import InferenceBundle  # noqa: E402
from inference.drift import feature_psi, proportions, psi, site_reference  # noqa: E402

# Per-run names, so two runs on one machine never remove each other's containers.
RUN = uuid.uuid4().hex[:8]
NET = f"da-lab-{RUN}"
SERVER = f"da-lab-server-{RUN}"
CAPTURE = f"da-lab-capture-{RUN}"
TOOLS_IMAGE = "da-lab-tools:2"
SERVER_IMAGE = "da-lab-server:1"
IMAGES = {"server": "python:3.12-alpine", "base": "alpine:3.23.8", "zeek": "zeek/zeek:9.0.1"}
PSI_MAJOR = 0.25
TOOL_PACKAGES = ("curl", "nmap", "nmap-scripts", "tcpdump", "hydra", "nikto", "apache2-utils")

# Built locally before any capture starts, so no package download ever
# appears in a pcap.
TOOLS_DOCKERFILE = f"""FROM {IMAGES['base']}
RUN apk add --no-cache {' '.join(TOOL_PACKAGES)}
"""
# PerSourcePenalties (OpenSSH >= 9.8, on by default) starts refusing a source
# after repeated failed logins. That is a defence working, but it cut hydra
# off a third of the way through its list, so the capture held a fraction of
# a brute force. Off here, so the phase is the attack the report says it is.
SERVER_DOCKERFILE = f"""FROM {IMAGES['server']}
RUN apk add --no-cache openssh-server && ssh-keygen -A && adduser -D lab \\
 && echo "PerSourcePenalties no" >> /etc/ssh/sshd_config
"""

SERVER_SETUP = (
    'echo "lab:$LAB_PW" | chpasswd && /usr/sbin/sshd '
    "&& mkdir -p /srv && cd /srv && head -c 2097152 /dev/urandom > big.bin "
    "&& head -c 20000 /dev/urandom > page.bin && echo ok > index.html "
    "&& exec python -m http.server 8080"
)

# A browsing-like mix: mostly small pages, some downloads, the odd 404.
BENIGN = (
    "for i in $(seq 1 150); do "
    "  case $((RANDOM % 6)) in "
    f"    0|1|2) p=/ ;; 3) p=/page.bin ;; 4) p=/big.bin ;; *) p=/missing-$i ;; "
    "  esac; "
    f"  curl -s -o /dev/null http://{SERVER}:8080$p; "
    "  sleep 0.$((RANDOM % 5)); "
    "done"
)

PHASES = {
    "baseline": BENIGN,
    "benign": BENIGN,
    "scan": f"nmap -sS -T4 -p 1-1024 {SERVER} && nmap -sV -p 8080 {SERVER}",
    # The tools exit non-zero when they "find" something or the target sheds
    # load; that is the attack working, not the lab failing. A missing tool
    # still fails the phase (`command -v` first), and an empty capture fails
    # the run, so `|| true` cannot hide a broken phase.
    "web_scan": ("command -v nikto.pl >/dev/null && "
                 f"{{ nikto.pl -h http://{SERVER}:8080 -maxtime 90s -nointeractive -ask no || true; }}"),
    "http_flood": f"command -v ab >/dev/null && {{ ab -q -r -n 2000 -c 50 http://{SERVER}:8080/ || true; }}",
    "ssh_bruteforce": ("command -v hydra >/dev/null && seq 1 120 | sed 's/^/guess-/' > /tmp/pw && "
                       f"{{ hydra -l lab -P /tmp/pw -t 4 -I ssh://{SERVER} || true; }}"),
}


def docker(*args: str, check: bool = True, output: bool = False) -> str:
    """Run docker; on failure, stop with docker's own explanation."""
    done = subprocess.run(["docker", *args], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and done.returncode != 0:
        raise SystemExit(f"docker {' '.join(args[:3])} ... failed ({done.returncode}):\n{done.stderr.strip()}")
    return done.stdout.strip() if output else ""


def provenance() -> dict:
    """Exactly what produced the numbers: image digests and tool versions."""
    digests = {name: docker("image", "inspect", "--format", "{{index .RepoDigests 0}}", image, output=True)
               for name, image in IMAGES.items()}
    names = "|".join(TOOL_PACKAGES)
    tools = docker("run", "--rm", TOOLS_IMAGE, "sh", "-c",
                   f"apk list --installed 2>/dev/null | grep -E '^({names})-[0-9]'", output=True)
    sshd = docker("run", "--rm", SERVER_IMAGE, "sh", "-c",
                  "apk list --installed 2>/dev/null | grep -E '^openssh-server-[0-9]'", output=True)
    zeek = docker("run", "--rm", IMAGES["zeek"], "zeek", "--version", output=True)
    python = docker("run", "--rm", SERVER_IMAGE, "python", "--version", output=True)
    return {"image_digests": digests, "tools_image_packages": sorted(tools.splitlines()),
            "server_image_packages": sshd.splitlines(), "zeek": zeek, "server_python": python}


def build_image(tag: str, dockerfile: str) -> None:
    built = subprocess.run(["docker", "build", "-q", "-t", tag, "-"], input=dockerfile,
                           text=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if built.returncode != 0:
        raise SystemExit(f"docker build of {tag} failed:\n{built.stderr.strip()}")


def cleanup() -> None:
    for name in (CAPTURE, SERVER):
        docker("rm", "-f", name, check=False)
    docker("network", "rm", NET, check=False)


# A phase only counts if its tool says the attack actually ran: a tool can
# connect and then give up, and a non-empty capture would still look like an
# attack. The matching line is kept in the report as evidence.
EVIDENCE = {
    "scan": r"Nmap done: 1 IP address \(1 host up\)",
    "web_scan": r"\d+ requests?: \d+ error",
    "http_flood": r"Complete requests:\s+\d+",
    # "0 of 1 target completed" means hydra gave up: not a finished attack.
    "ssh_bruteforce": r"1 of 1 target (successfully )?completed, \d+ valid passwords? found",
}


def tool_evidence(phase: str, output: str) -> str | None:
    pattern = EVIDENCE.get(phase)
    if pattern is None:
        return None
    match = re.search(pattern, output)
    if not match:
        tail = "\n".join(output.strip().splitlines()[-15:])
        raise SystemExit(f"phase {phase}: the tool did not report a completed attack; last output:\n{tail}")
    line_start = output.rfind("\n", 0, match.start()) + 1
    line_end = output.find("\n", match.end())
    return output[line_start:line_end if line_end >= 0 else None].strip()


def capture_phase(name: str, command: str, out_dir: Path) -> tuple[Path, str]:
    """Run one client phase while tcpdump records the server's interface."""
    docker("run", "-d", "--name", CAPTURE, "--network", f"container:{SERVER}",
           "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
           "-v", f"{out_dir}:/out", TOOLS_IMAGE,
           "tcpdump", "-i", "eth0", "-U", "-w", f"/out/{name}.pcap",
           "not arp and not port 53")
    time.sleep(2)  # let tcpdump attach before the first packet
    output = docker("run", "--rm", "--network", NET, TOOLS_IMAGE, "sh", "-c", f"{{ {command}; }} 2>&1",
                    output=True)
    time.sleep(2)  # let the last FIN/RST land
    docker("stop", "-t", "5", CAPTURE)  # SIGTERM: tcpdump flushes and closes the file
    docker("rm", CAPTURE)
    return out_dir / f"{name}.pcap", output


def zeek_conn_log(pcap: Path) -> Path:
    work = pcap.with_suffix("")
    work.mkdir(exist_ok=True)
    # -C: container NICs offload checksums, so captured ones look wrong.
    docker("run", "--rm", "-v", f"{pcap.parent}:/lab", "-w", f"/lab/{work.name}",
           IMAGES["zeek"], "zeek", "-C", "-r", f"/lab/{pcap.name}")
    conn = work / "conn.log"
    if not conn.exists():
        raise SystemExit(f"zeek wrote no conn.log for {pcap.name}")
    return conn


def drift_readout(reference: dict, records: list[dict], score: np.ndarray) -> dict:
    """PSI against a reference, with the drift job's code (inference.drift), but
    no minimum row count: lab phases are small."""
    columns = {name: [r.get(name) for r in records] for name in reference.get("features", {})}
    columns = {k: v for k, v in columns.items() if all(x is not None for x in v)}
    per_feature = feature_psi(reference, columns)
    top = sorted(per_feature.items(), key=lambda kv: -kv[1])
    return {
        "max_feature_psi": round(top[0][1], 3) if top else None,
        f"features_over_{PSI_MAJOR}": sum(1 for _, v in top if v > PSI_MAJOR),
        "features_scored": len(top),
        "top_features": {k: round(v, 3) for k, v in top[:6]},
        "attack_score_psi": round(psi(reference["attack_score"]["proportions"],
                                      proportions(reference["attack_score"], score)), 3),
    }


def score_phase(conn_log: Path, phase: str, bundle: InferenceBundle) -> tuple[dict, list[dict], np.ndarray]:
    messages = list(build_messages_from_conn_log(conn_log, f"lab-{phase}", FlowFeatureExtractor()))
    if not messages:
        raise SystemExit(f"no flows extracted for phase {phase}")
    records = [m["features"] for m in messages]
    proba = bundle.predict_proba(bundle.transform(records))
    score = bundle.attack_score(proba)
    kind = bundle.attack_type(proba)
    alert = score >= bundle.threshold
    summary = {
        "flows": len(messages),
        "alerts": int(alert.sum()),
        "alert_rate": round(float(alert.mean()), 4),
        "predicted_type_of_alerts": dict(Counter(bundle.class_names[k] for k, a in zip(kind, alert) if a)),
        "attack_score_quantiles": {f"p{q}": round(float(np.percentile(score, q)), 4)
                                   for q in (5, 25, 50, 75, 95, 100)},
        "argus_state_mix": dict(Counter(r.get("state") for r in records).most_common()),
        # The sensor's per-source scan test (src/ingestion/scan_detector.py).
        "scan_detections": [
            {k: d[k] for k in ("src_ip", "first_contacts", "failed_first_contacts", "log_likelihood_ratio")}
            for m in messages for d in m.get("detections", [])],
    }
    return summary, records, score


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="xgb-live-v2.1")
    ap.add_argument("--keep", action="store_true", help="keep pcaps and Zeek logs under data/lab/")
    args = ap.parse_args()

    if not shutil.which("docker"):
        raise SystemExit("docker is not on PATH")
    bundle_dir = ROOT / "models" / "bundles" / args.version
    bundle = InferenceBundle.load(bundle_dir)
    training_ref = json.loads((bundle_dir / "bundle.json").read_text(encoding="utf-8")).get("reference", {})
    if not training_ref.get("features"):
        raise SystemExit(f"{args.version} has no drift reference")
    out_dir = (DATA_DIR / "lab" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")).resolve()
    out_dir.mkdir(parents=True)

    print("building lab images (server with sshd; client tools)...")
    for image in IMAGES.values():
        docker("pull", "-q", image)
    build_image(TOOLS_IMAGE, TOOLS_DOCKERFILE)
    build_image(SERVER_IMAGE, SERVER_DOCKERFILE)
    phases: dict[str, tuple[dict, list[dict], np.ndarray]] = {}
    try:
        docker("network", "create", NET)
        # Random per run and never in the brute-force list: every guess fails.
        docker("run", "-d", "--name", SERVER, "--network", NET, "-e", f"LAB_PW={secrets.token_urlsafe(24)}",
               SERVER_IMAGE, "sh", "-c", SERVER_SETUP)
        time.sleep(3)
        for phase, command in PHASES.items():
            print(f"phase {phase}: capturing...")
            pcap, output = capture_phase(phase, command, out_dir)
            evidence = tool_evidence(phase, output)
            phases[phase] = score_phase(zeek_conn_log(pcap), phase, bundle)
            if evidence:
                phases[phase][0]["tool_evidence"] = evidence
    finally:
        cleanup()

    _, base_records, base_scores = phases["baseline"]
    site_ref = site_reference(base_records, base_scores, bundle.categorical, training_ref["features"],
                              training_ref["attack_score"]["edges"])
    results = {}
    for phase, (summary, records, score) in phases.items():
        summary["drift_vs_training_reference"] = drift_readout(training_ref, records, score)
        if phase != "baseline":
            summary["drift_vs_site_baseline"] = drift_readout(site_ref, records, score)
        results[phase] = summary
        print(f"{phase}: {json.dumps(summary)}")

    report = {
        "model_version": bundle.version,
        "threshold": bundle.threshold,
        "images": IMAGES,
        "provenance": provenance(),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "phases": results,
        "note": "Lab check on one host pair, not an evaluation; see results/EVALUATION.md.",
    }
    (RESULTS_DIR / "zeek_lab.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {RESULTS_DIR / 'zeek_lab.json'}")
    if not args.keep:
        shutil.rmtree(out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
