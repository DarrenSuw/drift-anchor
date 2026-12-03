"""
Send packet captures from your own network to the live pipeline, as a sensor.

    python scripts/ingest_capture.py --sensor home-01 day1.pcapng day2.pcapng          # dry run
    python scripts/ingest_capture.py --sensor home-01 --send day1.pcapng day2.pcapng   # publish

Capture only traffic you are allowed to monitor: your own devices on your
own network. On Windows, the built-in pktmon needs an administrator
terminal:

    netsh wlan show interfaces > day1.wifi.txt   # log SSID/BSSID/channel/cipher alongside the capture
    pktmon start --capture --comp nics --pkt-size 0 --file-size 2048
    ...                                     # a few hours of normal use
    # --comp nics: log each packet once, at the network adapter
    # --pkt-size 0: whole packets (the default keeps 128 bytes, too few for
    #   Zeek to recognise TLS or HTTP, and `service` is a model feature)
    # --file-size: MB; stop before it fills
    pktmon stop
    pktmon etl2pcap PktMon.etl --out day1.pcapng

What it does, per capture:
  1. stops at a truncated final packet (an interrupted capture ends
     mid-record, and Zeek then drops the flows still open);
  2. converts the framing to Ethernet when needed. On Wi-Fi, Windows
     pktmon writes native 802.11 frames but labels the file as Ethernet,
     so Zeek finds no IP and builds no flows; this unwraps each data
     frame's IP payload into an Ethernet frame (encrypted and non-data
     frames, which carry no readable IP, are dropped);
  3. removes repeated copies of packets when the capture is full of them.
     pktmon without `--comp nics` logs a packet once per driver it passes,
     which would double every byte and packet count the model reads.
     Exact copies within DUP_WINDOW packets of each other are dropped, but
     only when they are over DUP_SHARE_TO_DEDUPE of the capture, so a
     normal capture's few genuine retransmissions are kept;
  4. runs the same Zeek the study used (zeek/zeek:9.0.1, in docker) and
     caches its conn.log by the capture's SHA-256. Zeek's connection ids
     become the flow ids, so re-sending a capture repeats the same flow
     ids instead of inventing new flows;
  5. builds the sensor's messages with one feature extractor and scan test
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
MAX_PROTECTED_SHARE = 0.25
MAX_UNIDIRECTIONAL_443_SHARE = 0.80
MIN_443_FLOWS_FOR_GUARD = 20
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAPNG_IDB, PCAPNG_EPB, PCAPNG_SPB = 1, 6, 3
DOT11_SNAP = b"\xaa\xaa\x03\x00\x00\x00"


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


# ─── reading packets (classic pcap and pcapng) ───────────────────────────────

def read_packets(path: Path):
    """(timestamp seconds, packet bytes) for every packet, in order, stopping
    at a truncated final record. Classic pcap and pcapng, either byte order;
    the pcapng timestamp resolution comes from the interface header."""
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic == PCAPNG_MAGIC:
            yield from _pcapng_packets(f)
        else:
            yield from _pcap_packets(f)


def _pcap_packets(f):
    header = f.read(24)
    if len(header) < 24:
        return
    magic = header[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    while True:
        rec = f.read(16)
        if len(rec) < 16:
            return
        sec, frac, incl, _ = struct.unpack(endian + "IIII", rec)
        data = f.read(incl)
        if len(data) < incl:
            return
        yield sec + frac / (1e9 if nano else 1e6), data


def _tsresol(idb_body: bytes, endian: str) -> float:
    """The if_tsresol option of a pcapng interface block (default 1e-6)."""
    options, i = idb_body[8:], 0  # skip linktype(2) reserved(2) snaplen(4)
    while i + 4 <= len(options):
        code, ln = struct.unpack(endian + "HH", options[i:i + 4])
        if code == 0:  # opt_endofopt
            break
        if code == 9 and ln >= 1:  # if_tsresol
            b = options[i + 4]
            return 1.0 / (1 << (b & 0x7F)) if b & 0x80 else 10.0 ** (-b)
        i += 4 + (ln + 3) // 4 * 4
    return 1e-6


def _pcapng_packets(f):
    endian, tsresols = "<", []   # one resolution per interface, in interface-block order
    while True:
        pre = f.read(8)
        if len(pre) < 8:
            return
        if pre[:4] == PCAPNG_MAGIC:  # a section header sets the byte order, and restarts interfaces
            bom = f.read(4)
            f.seek(-4, 1)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            tsresols = []
        btype, length = struct.unpack(endian + "II", pre)
        if length < 12 or length % 4:
            return
        rest = f.read(length - 8)
        if len(rest) < length - 8:
            return
        if btype == PCAPNG_IDB:
            tsresols.append(_tsresol(rest[:length - 12], endian))
        elif btype == PCAPNG_EPB:
            iface, tsh, tsl, cap_len = struct.unpack(endian + "IIII", rest[0:16])
            res = tsresols[iface] if iface < len(tsresols) else 1e-6
            yield ((tsh << 32) | tsl) * res, rest[20:20 + cap_len]
        elif btype == PCAPNG_SPB:
            yield 0.0, rest[4:length - 12]


# ─── raw records, for passing a capture through unchanged ────────────────────

def records(path: Path):
    """(raw record bytes, packet bytes or None) for every record, in order,
    stopping at a truncated one. Preserves the file's own framing and link
    type for captures that do not need repair."""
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
        if pre[:4] == PCAPNG_MAGIC:
            bom = f.read(4)
            f.seek(-4, 1)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        btype, length = struct.unpack(endian + "II", pre)
        if length < 12 or length % 4:
            return
        rest = f.read(length - 8)
        if len(rest) < length - 8:
            return
        data = None
        if btype == PCAPNG_EPB:
            data = rest[20:20 + struct.unpack(endian + "I", rest[12:16])[0]]
        elif btype == PCAPNG_SPB:
            data = rest[4:length - 12]
        yield pre + rest, data


def _dedupe_share(digests):
    """(duplicate count, total) for a stream of per-packet digests, a duplicate
    being one seen among the previous DUP_WINDOW packets."""
    recent: deque[bytes] = deque(maxlen=DUP_WINDOW)
    dups = total = 0
    for d in digests:
        total += 1
        dups += d in recent
        recent.append(d)
    return dups, total


# ─── framing: Ethernet, or Windows pktmon's native 802.11 ────────────────────

def dot11_to_ethernet(frame: bytes) -> bytes | None:
    """An 802.11 data frame carrying LLC/SNAP -> an Ethernet frame with the
    same IP payload, or None for anything without a readable IP payload
    (management and control frames, and encrypted — "protected" — frames).
    The MAC addresses are cosmetic here; connections are keyed on the IP
    addresses inside, which this leaves untouched."""
    if len(frame) < 24:
        return None
    fc0, fc1 = frame[0], frame[1]
    if (fc0 >> 2) & 3 != 2 or (fc1 >> 6) & 1:  # not a data frame, or protected
        return None
    tods, fromds = fc1 & 1, (fc1 >> 1) & 1
    hdr = 24 + (6 if tods and fromds else 0) + (2 if (fc0 >> 4) & 0xF >= 8 else 0)
    if frame[hdr:hdr + 6] != DOT11_SNAP:
        return None
    ethertype, payload = frame[hdr + 6:hdr + 8], frame[hdr + 8:]
    a1, a2, a3 = frame[4:10], frame[10:16], frame[16:22]
    dst_mac, src_mac = (a1, a3) if fromds else (a3, a2) if tods else (a1, a2)
    return dst_mac + src_mac + ethertype + payload


def _is_ethernet_ip(data: bytes) -> bool:
    if len(data) < 14:
        return False
    etype = struct.unpack(">H", data[12:14])[0]
    if etype == 0x8100 and len(data) >= 18:  # VLAN tag
        etype = struct.unpack(">H", data[16:18])[0]
    return etype in (0x0800, 0x86DD, 0x0806)


def detect_framing(path: Path, sample: int = 4000) -> str:
    """'ethernet' or '802.11', from the first `sample` packets. Windows
    pktmon labels a Wi-Fi capture as Ethernet in the file header but writes
    native 802.11 frames, so the header's link type cannot be trusted."""
    eth = dot11 = 0
    for _, data in read_packets(path):
        if _is_ethernet_ip(data):
            eth += 1
        elif dot11_to_ethernet(data) is not None:
            dot11 += 1
        if eth + dot11 >= sample:
            break
    return "802.11" if dot11 > eth else "ethernet"


PCAP_ETHERNET_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)


def _digest(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=16).digest()


def normalize(src: Path, dst: Path) -> dict:
    """Write dst as a capture Zeek can read. A Windows pktmon Wi-Fi capture
    (native 802.11 mislabelled as Ethernet) is converted frame by frame to a
    classic Ethernet pcap; every other capture is passed through with its own
    link type untouched, so Zeek handles it exactly as it would the original.
    Repeated packet copies are dropped when they fill the capture (pktmon
    logs a packet once per driver edge without --comp nics)."""
    framing = detect_framing(src)
    if framing == "802.11":
        return {"framing": framing, **_convert_dot11(src, dst)}
    return {"framing": framing, **_passthrough(src, dst)}


def _convert_dot11(src: Path, dst: Path) -> dict:
    """802.11 -> classic Ethernet pcap, carrying real timestamps. Duplicates
    are judged on the *original* frame, which still carries the 802.11
    sequence and retry fields, so two distinct packets with identical IP
    bytes are not mistaken for copies. Two passes: measure, then write."""
    dropped = dups = packets = 0
    protected_data = fromds_data = fromds_protected = 0
    recent: deque[bytes] = deque(maxlen=DUP_WINDOW)
    for _, frame in read_packets(src):
        if len(frame) >= 2 and ((frame[0] >> 2) & 3) == 2:
            is_prot = bool((frame[1] >> 6) & 1)
            is_fromds = bool((frame[1] >> 1) & 1)
            if is_prot:
                protected_data += 1
            if is_fromds:
                fromds_data += 1
                if is_prot:
                    fromds_protected += 1
        if dot11_to_ethernet(frame) is None:
            dropped += 1
            continue
        packets += 1
        d = _digest(frame)
        dups += d in recent
        recent.append(d)
    dedupe = dups / max(packets, 1) > DUP_SHARE_TO_DEDUPE

    recent.clear()
    with open(dst, "wb") as g:
        g.write(PCAP_ETHERNET_HEADER)
        for ts, frame in read_packets(src):
            eth = dot11_to_ethernet(frame)
            if eth is None:
                continue
            d = _digest(frame)
            is_dup = d in recent
            recent.append(d)
            if dedupe and is_dup:
                continue
            sec = int(ts)
            usec = min(int((ts - sec) * 1e6), 999_999)
            g.write(struct.pack("<IIII", sec, usec, len(eth), len(eth)) + eth)
    total_data = packets + protected_data
    return {
        "packets": packets,
        "frames_dropped_no_ip": dropped,
        "protected_frames_dropped": protected_data,
        "protected_data_share": round(protected_data / max(total_data, 1), 4),
        "fromds_protected_share": round(fromds_protected / max(fromds_data, 1), 4),
        "duplicate_share": round(dups / max(packets, 1), 4),
        "deduplicated": dedupe,
        "packets_kept": packets - (dups if dedupe else 0),
    }


def _passthrough(src: Path, dst: Path) -> dict:
    """Copy the capture unchanged but for a truncated tail and, if they fill
    it, repeated packet copies — preserving its own link type so Zeek reads
    whatever framing it declares (Ethernet, Linux cooked, ...)."""
    dups, packets = _dedupe_share(_digest(d) for _, d in records(src) if d is not None)
    dedupe = dups / max(packets, 1) > DUP_SHARE_TO_DEDUPE

    recent: deque[bytes] = deque(maxlen=DUP_WINDOW)
    with open(dst, "wb") as g:
        for raw, data in records(src):
            if data is None:
                g.write(raw)
                continue
            d = _digest(data)
            is_dup = d in recent
            recent.append(d)
            if not (dedupe and is_dup):
                g.write(raw)
    return {"packets": packets, "frames_dropped_no_ip": 0,
            "duplicate_share": round(dups / max(packets, 1), 4), "deduplicated": dedupe,
            "packets_kept": packets - (dups if dedupe else 0)}


# ─── per capture ─────────────────────────────────────────────────────────────

def zeek_capture(path: Path) -> dict:
    """Normalised Ethernet pcap + Zeek conn.log, cached by the capture's hash."""
    digest = sha256(path)
    out = WORK / digest[:16]
    info_path = out / "prepare.json"
    if (out / "zeek" / "conn.log").exists() and info_path.exists():
        info = json.loads(info_path.read_text(encoding="utf-8"))
    else:
        out.mkdir(parents=True, exist_ok=True)
        prepared = out / "capture.pcap"
        info = {"source": str(path), "sha256": digest, **normalize(path, prepared)}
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


def check_capture_quality(capture_info: dict, conn_log: Path | None = None) -> list[str]:
    """Return human-readable reasons if an 802.11 capture lost inbound traffic
    (e.g. pktmon recorded WPA2/WPA3 RX frames with Protected=1 pre-decryption),
    making the resulting flows unfit for calibration or evaluation."""
    issues: list[str] = []
    prot_share = float(capture_info.get("protected_data_share", 0.0))
    fromds_prot = float(capture_info.get("fromds_protected_share", 0.0))
    if prot_share > MAX_PROTECTED_SHARE or fromds_prot > 0.5:
        issues.append(
            f"{prot_share:.1%} of 802.11 data frames ({capture_info.get('protected_frames_dropped', 0):,}) "
            f"and {fromds_prot:.1%} of inbound AP->client (fromds=1) frames had Protected=1 and were dropped"
        )
    if conn_log and conn_log.exists():
        tls_or_quic = one_way = 0
        fields = None
        with open(conn_log, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#fields\t"):
                    fields = line.split("\t")[1:]
                elif not line.startswith("#") and fields:
                    vals = line.split("\t")
                    if len(vals) != len(fields):
                        continue
                    row = dict(zip(fields, vals))
                    if row.get("id.resp_p") == "443":
                        tls_or_quic += 1
                        if row.get("resp_pkts") == "0":
                            one_way += 1
        if tls_or_quic >= MIN_443_FLOWS_FOR_GUARD and (one_way / tls_or_quic) > MAX_UNIDIRECTIONAL_443_SHARE:
            issues.append(
                f"{one_way:,}/{tls_or_quic:,} ({one_way / tls_or_quic:.1%}) port-443 flows have "
                "resp_pkts == 0 (inbound replies missing)"
            )
    return issues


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
        entry = {"source": c["source"], "sent_at": at, "queue": queue,
                 "flows_published_in_run": published}
        if c.get("quality_override"):
            entry["quality_override"] = True
            entry["quality_issues"] = c.get("quality_issues", [])
        ledger[c["sha256"]] = entry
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
    ap.add_argument("--allow-asymmetric", action="store_true",
                    help="allow publishing captures that fail the inbound-frame / one-way :443 quality guard")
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
        wifi = " (Wi-Fi 802.11 -> Ethernet)" if c.get("framing") == "802.11" else ""
        noip = f", {c['frames_dropped_no_ip']:,} non-IP frames dropped" if c.get("frames_dropped_no_ip") else ""
        print(f"  {p.name}: {c['packets']:,} packets{wifi}{flag}{noip}")
        captures.append(c)
    if not captures:
        print("nothing to send")
        return 0

    quality_errors = []
    for c in captures:
        issues = check_capture_quality(c, c.get("conn_log"))
        if issues:
            c["quality_issues"] = issues
            quality_errors.append(f"{Path(c['source']).name}: {'; '.join(issues)}")
    if quality_errors:
        for err in quality_errors:
            print(f"QUALITY GUARD: {err}")
        if not args.allow_asymmetric:
            print("FAIL: capture dropped inbound/encrypted frames and is unfit for baseline or evaluation "
                  "(pass --allow-asymmetric to override).")
            return 1
        for c in captures:
            if c.get("quality_issues"):
                c["quality_override"] = True
        print("WARNING: --allow-asymmetric override active; quality_override=true will be recorded in the ledger.")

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
