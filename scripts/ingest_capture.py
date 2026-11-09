"""
Send packet captures from your own network to the live pipeline, as a sensor.

    python scripts/ingest_capture.py --sensor home-01 day1.pcapng day2.pcapng          # dry run
    python scripts/ingest_capture.py --sensor home-01 --send day1.pcapng day2.pcapng   # publish

Capture only traffic you are allowed to monitor: your own devices on your
own network. On Windows, the built-in pktmon needs an administrator
terminal:

    pktmon start --capture --comp nics --pkt-size 0 --file-size 2048
    ...                                     # a few hours of normal use
    # --comp nics: log each packet once, at the network adapter
    # --pkt-size 0: whole packets (the default keeps 128 bytes, too few for
    #   Zeek to recognise TLS or HTTP, and `service` is a model feature)
    # --file-size: MB; stop before it fills
    pktmon stop
    pktmon etl2pcap PktMon.etl --out day1.pcapng

What it does, per capture:
  1. trims a truncated final packet (an interrupted capture ends mid-record,
     and Zeek then drops the flows still open);
  2. removes repeated copies of packets when the capture is full of them.
     pktmon without `--comp nics` logs a packet once per driver it passes,
     which would double every byte and packet count the model reads.
     Exact copies within DUP_WINDOW packets of each other are dropped, but
     only when they are over DUP_SHARE_TO_DEDUPE of the capture, so a
     normal capture's few genuine retransmissions are kept;
  3. runs the same Zeek the study used (zeek/zeek:9.0.1, in docker) and
     caches its conn.log by the capture's SHA-256. Zeek's connection ids
     become the flow ids, so re-sending a capture repeats the same flow
     ids instead of inventing new flows;
  4. builds the sensor's messages with one feature extractor and scan test
     across all the captures given, oldest first, as a running sensor
     would see them.

Dry run (the default) prints what would be sent. --send publishes to the
pipeline's SQS queue (DRIFT_ANCHOR_SQS_URL, or `terraform output
sqs_queue_url`), with your default AWS credentials. A ledger of sent
captures (data/ingested/<sensor>.json) refuses to send one twice.

The prediction log is partitioned by the day a flow is *scored*, not the
day it was captured. scripts/site_baseline.py and
scripts/sensor_thresholds.py select days of that log, so --days must cover
the days you ran --send.

Cost: one SQS request per 10 flows, well inside the always-free tier at
home-network volumes. MAX_FLOWS caps one run; raise it with --max-flows.
What is sent: each flow's addresses, ports, timing and byte counts, kept
in your account (alerts for 30 days, the prediction log for its retention
period), as for any sensor.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from contracts import SYNTHETIC_SENSOR_PREFIX  # noqa: E402

WORK = ROOT / "data" / "captures"
LEDGER_DIR = ROOT / "data" / "ingested"
SENSOR_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
DUP_WINDOW = 8
DUP_SHARE_TO_DEDUPE = 0.2
MAX_FLOWS = 200_000
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAPNG_EPB, PCAPNG_SPB = 6, 3


def _cic():
    spec = importlib.util.spec_from_file_location("cic_ids2018", ROOT / "scripts" / "cic_ids2018.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_sensor_id(sensor: str) -> str:
    if sensor.startswith(SYNTHETIC_SENSOR_PREFIX):
        raise SystemExit(f"sensor ids starting {SYNTHETIC_SENSOR_PREFIX!r} are the smoke test's: they never "
                         "notify or count. Use --smoke to send a test capture that way.")
    if not SENSOR_RE.match(sensor):
        raise SystemExit("sensor id: 2-32 characters, lowercase letters, digits and '-', e.g. home-01")
    return sensor


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ─── packet records (classic pcap and pcapng) ────────────────────────────────

def records(path: Path):
    """(raw record bytes, packet bytes or None) for every record in the file,
    in order, stopping at a truncated one. pcapng blocks that carry no
    packet (section and interface headers, statistics) give None."""
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic == PCAPNG_MAGIC:
            yield from _pcapng_records(f)
        else:
            yield from _pcap_records(f)


def _pcap_records(f):
    header = f.read(24)
    if len(header) < 24:
        return
    endian = "<" if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    yield header, None
    while True:
        rec = f.read(16)
        if len(rec) < 16:
            return
        incl = struct.unpack(endian + "IIII", rec)[2]
        data = f.read(incl)
        if len(data) < incl:
            return
        yield rec + data, data


def _pcapng_records(f):
    endian = "<"
    while True:
        pre = f.read(8)
        if len(pre) < 8:
            return
        if pre[:4] == PCAPNG_MAGIC:  # a section header sets the byte order of what follows
            bom = f.read(4)
            f.seek(-4, 1)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        btype, length = struct.unpack(endian + "II", pre)
        if length < 12 or length % 4:
            return
        rest = f.read(length - 8)
        if len(rest) < length - 8:
            return
        block = pre + rest
        data = None
        if btype == PCAPNG_EPB:
            cap_len = struct.unpack(endian + "I", rest[12:16])[0]
            data = rest[20:20 + cap_len]
        elif btype == PCAPNG_SPB:
            data = rest[4:length - 12]
        yield block, data


def with_duplicate_flags(recs, window: int = DUP_WINDOW):
    """(raw, is_packet, is_duplicate) per record: a packet is a duplicate if
    its exact bytes appeared among the previous `window` packets. Streams,
    so a capture of several GB is never held in memory."""
    recent: deque[bytes] = deque(maxlen=window)
    for raw, data in recs:
        if data is None:
            yield raw, False, False
            continue
        digest = hashlib.blake2b(data, digest_size=16).digest()
        yield raw, True, digest in recent
        recent.append(digest)


def prepare(src: Path, dst: Path) -> dict:
    """Copy src to dst without a truncated tail, and without repeated packet
    copies if they are over DUP_SHARE_TO_DEDUPE of the capture. Two passes:
    count first, then copy."""
    packets = dups = 0
    for _, is_packet, is_dup in with_duplicate_flags(records(src)):
        packets += is_packet
        dups += is_dup
    share = dups / max(packets, 1)
    dedupe = share > DUP_SHARE_TO_DEDUPE
    with open(dst, "wb") as g:
        for raw, _, is_dup in with_duplicate_flags(records(src)):
            if not (dedupe and is_dup):
                g.write(raw)
    return {"packets": packets, "duplicate_share": round(share, 4), "deduplicated": dedupe,
            "packets_kept": packets - (dups if dedupe else 0)}


# ─── per capture ─────────────────────────────────────────────────────────────

def zeek_capture(path: Path) -> dict:
    """Prepared copy + Zeek conn.log, cached by the capture's hash."""
    digest = sha256(path)
    out = WORK / digest[:16]
    info_path = out / "prepare.json"
    if (out / "zeek" / "conn.log").exists() and info_path.exists():
        info = json.loads(info_path.read_text(encoding="utf-8"))
    else:
        out.mkdir(parents=True, exist_ok=True)
        with open(path, "rb") as f:
            ext = ".pcapng" if f.read(4) == PCAPNG_MAGIC else ".pcap"
        prepared = out / f"capture{ext}"
        info = {"source": str(path), "sha256": digest, **prepare(path, prepared)}
        _cic().zeek(prepared, out / "zeek")
        prepared.unlink()  # the conn.log is all that is needed from here
        info_path.write_text(json.dumps(info, indent=2), encoding="utf-8")
    return {**info, "conn_log": out / "zeek" / "conn.log"}


def first_ts(conn_log: Path) -> float:
    with open(conn_log, encoding="utf-8", errors="replace") as f:
        stamps = [float(line.split("\t", 1)[0]) for line in f if line and not line.startswith("#")]
    return min(stamps) if stamps else float("inf")


class TooManyFlows(SystemExit):
    pass


def build_messages(conn_logs: list[Path], sensor: str, max_flows: int | None = None) -> list[dict]:
    """One extractor and one scan test across all captures, oldest first.
    Stops at the first flow over max_flows, before the rest is in memory."""
    from src.ingestion.feature_extractor import FlowFeatureExtractor
    from src.ingestion.scan_detector import ThresholdRandomWalk
    from src.ingestion.zeek_parser import build_messages_from_conn_log

    extractor, trw = FlowFeatureExtractor(), ThresholdRandomWalk()
    out: list[dict] = []
    for log in sorted(conn_logs, key=first_ts):
        for m in build_messages_from_conn_log(log, sensor, extractor, trw):
            if max_flows is not None and len(out) >= max_flows:
                raise TooManyFlows(f"over --max-flows {max_flows:,} flows: send fewer captures per run, "
                                   "or raise it knowingly (one SQS request per 10 flows)")
            out.append(m)
    return out


def summary(messages: list[dict]) -> dict:
    if not messages:
        return {"flows": 0}
    ts = [m["ts"] for m in messages]
    fmt = "%Y-%m-%d %H:%M"
    return {
        "flows": len(messages),
        "from_utc": datetime.fromtimestamp(min(ts), tz=timezone.utc).strftime(fmt),
        "to_utc": datetime.fromtimestamp(max(ts), tz=timezone.utc).strftime(fmt),
        "services": dict(Counter(m["features"].get("service") for m in messages).most_common(6)),
        "scan_test_detections": sum(len(m.get("detections", [])) for m in messages),
    }


# ─── ledger ──────────────────────────────────────────────────────────────────

def ledger_path(sensor: str) -> Path:
    return LEDGER_DIR / f"{sensor}.json"


def read_ledger(sensor: str) -> dict:
    p = ledger_path(sensor)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def record_sent(sensor: str, captures: list[dict], published: int, queue: str) -> None:
    ledger = read_ledger(sensor)
    at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for c in captures:
        ledger[c["sha256"]] = {"source": c["source"], "sent_at": at, "queue": queue,
                               "flows_published_in_run": published}
    LEDGER_DIR.mkdir(parents=True, exist_ok=True)
    ledger_path(sensor).write_text(json.dumps(ledger, indent=2), encoding="utf-8")


# ─── main ────────────────────────────────────────────────────────────────────

def queue_url() -> str:
    url = os.environ.get("DRIFT_ANCHOR_SQS_URL", "")
    if url:
        return url
    return subprocess.check_output(["terraform", f"-chdir={ROOT / 'infra'}", "output", "-raw", "sqs_queue_url"],
                                   text=True).strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("captures", nargs="+", type=Path, help="pcap or pcapng files")
    who = ap.add_mutually_exclusive_group(required=True)
    who.add_argument("--sensor", help="this capture point's id, e.g. home-01 (keep it the same every day)")
    who.add_argument("--smoke", action="store_true",
                     help="send as a smoke-test sensor (e2e-...): scored end to end; its alerts are stored "
                          "but never notify, and it never counts toward metrics or drift")
    ap.add_argument("--send", action="store_true", help="publish to the pipeline (default: dry run)")
    ap.add_argument("--force", action="store_true", help="send captures this sensor already sent")
    ap.add_argument("--max-flows", type=int, default=MAX_FLOWS)
    ap.add_argument("--region", default="ap-southeast-1")
    args = ap.parse_args()

    if args.smoke:
        sensor = f"{SYNTHETIC_SENSOR_PREFIX}ingest-{datetime.now(timezone.utc):%Y%m%d%H%M%S}"
    else:
        sensor = check_sensor_id(args.sensor)
    for p in args.captures:
        if not p.is_file():
            raise SystemExit(f"no such capture: {p}")
    if shutil.which("docker") is None:
        raise SystemExit("docker is needed to run Zeek")

    sent = read_ledger(sensor)
    captures, in_run = [], set()
    for p in args.captures:
        c = zeek_capture(p)
        if c["sha256"] in in_run:
            print(f"  {p.name}: the same capture as one already in this run; skipped")
            continue
        in_run.add(c["sha256"])
        if c["sha256"] in sent and not args.force:
            print(f"  {p.name}: already sent for {sensor} at {sent[c['sha256']]['sent_at']}; skipped "
                  "(--force to send again)")
            continue
        flag = (f", {c['duplicate_share']:.0%} repeated packets removed" if c["deduplicated"]
                else f", {c['duplicate_share']:.1%} repeated packets kept")
        print(f"  {p.name}: {c['packets']:,} packets{flag}")
        captures.append(c)
    if not captures:
        print("nothing to send")
        return 0

    messages = build_messages([c["conn_log"] for c in captures], sensor, max_flows=args.max_flows)
    print(f"{sensor}: {json.dumps(summary(messages))}")
    if not args.send:
        print("dry run: nothing sent. Add --send to publish.")
        return 0

    os.environ.setdefault("AWS_DEFAULT_REGION", args.region)
    os.environ["DRIFT_ANCHOR_ENV"] = "aws"
    os.environ["DRIFT_ANCHOR_SQS_URL"] = url = queue_url()
    from src.ingestion.sqs_publisher import SQSPublisher

    publisher, published, failed = SQSPublisher(), 0, 0
    for i in range(0, len(messages), 500):
        r = publisher.publish(messages[i:i + 500])
        published, failed = published + r.successful, failed + r.failed
        print(f"  sent {published:,}/{len(messages):,}", end="\r", flush=True)
    print()
    if failed:
        print(f"FAIL: {failed:,} of {len(messages):,} flows were not sent; nothing recorded in the ledger. "
              "Re-run to send again: the flow ids repeat, so alerts are not duplicated.")
        return 1
    if not args.smoke:
        record_sent(sensor, captures, published, url)
    print(f"sent {published:,} flows as {sensor}. They are scored within a minute or two; see the dashboard "
          "(terraform output dashboard_url) and the alerts API.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
