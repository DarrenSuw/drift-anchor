"""scripts/ingest_capture.py: packet reading, Wi-Fi conversion, dedup, sensor ids, ledger."""
import importlib.util
import struct
from pathlib import Path

import pytest

_spec_file = importlib.util.spec_from_file_location(
    "ingest_capture", Path(__file__).resolve().parents[1] / "scripts" / "ingest_capture.py")
ic = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(ic)


# ─── capture builders ────────────────────────────────────────────────────────

def _eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
    """An Ethernet/IPv4-looking frame: dst, src, ethertype, payload."""
    return b"\x11" * 6 + b"\x22" * 6 + struct.pack(">H", ethertype) + payload


def _dot11(payload: bytes, ethertype: int = 0x0800, protected: bool = False, qos: bool = False,
           seq: int = 0, fromds: bool = False) -> bytes:
    """An 802.11 data frame carrying LLC/SNAP + payload (addr1=aa, addr2=bb)."""
    fc0 = (8 if qos else 0) << 4 | (2 << 2)      # subtype 8 (QoS) or 0 (data), type 2 (data)
    fc1 = ((1 << 6) if protected else 0) | ((1 << 1) if fromds else 0)
    hdr = (struct.pack("BB", fc0, fc1) + b"\x00\x00" + b"\xaa" * 6 + b"\xbb" * 6 + b"\xcc" * 6
           + struct.pack("<H", seq))             # sequence control
    if qos:
        hdr += b"\x00\x00"
    snap = b"\xaa\xaa\x03\x00\x00\x00" + struct.pack(">H", ethertype)
    return hdr + snap + payload


def _mgmt() -> bytes:
    return struct.pack("BB", 0x00, 0x00) + b"\x00" * 30   # type 0 (management): no IP


def _pcap(path: Path, packets, truncate_last: bool = False, repeat: int = 1, times=None) -> None:
    times = times or [(i, 0) for i in range(len(packets))]
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # Ethernet, microsecond
        for (sec, frac), data in zip(times, packets):
            f.write((struct.pack("<IIII", sec, frac, len(data), len(data)) + data) * repeat)
        if truncate_last:
            f.write(struct.pack("<IIII", 99, 0, 100, 100) + b"x" * 10)


def _block(btype: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    n = len(body) + 12
    return struct.pack("<II", btype, n) + body + struct.pack("<I", n)


def _pcapng(path: Path, packets, truncate_last: bool = False, repeat: int = 1, times=None) -> None:
    times = times or list(range(len(packets)))   # timestamp ticks (default resolution 1e-6)
    with open(path, "wb") as f:
        f.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))  # section header
        f.write(_block(1, struct.pack("<HHI", 1, 0, 65535)))                     # interface: Ethernet
        for tsl, data in zip(times, packets):
            f.write(_block(6, struct.pack("<IIIII", 0, 0, tsl, len(data), len(data)) + data) * repeat)
        if truncate_last:
            f.write(_block(6, struct.pack("<IIIII", 0, 0, 9, 3, 3) + b"abc")[:-6])


IP = [_eth(bytes([i]) * (20 + i)) for i in range(10)]


# ─── reading packets ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("writer", [_pcap, _pcapng])
def test_read_packets_reads_all_and_stops_at_a_truncated_one(tmp_path, writer):
    p = tmp_path / "c"
    writer(p, IP, truncate_last=True)
    assert [d for _, d in ic.read_packets(p)] == IP


def test_pcapng_timestamps_use_the_interface_resolution(tmp_path):
    p = tmp_path / "c"
    _pcapng(p, IP[:2], times=[1_000_000, 2_500_000])   # ticks at the default 1e-6
    assert [t for t, _ in ic.read_packets(p)] == [1.0, 2.5]


def test_pcap_microsecond_timestamps(tmp_path):
    p = tmp_path / "c"
    _pcap(p, IP[:2], times=[(5, 250_000), (6, 0)])
    assert [round(t, 6) for t, _ in ic.read_packets(p)] == [5.25, 6.0]


# ─── Wi-Fi 802.11 -> Ethernet ────────────────────────────────────────────────

def test_dot11_to_ethernet_unwraps_a_data_frame():
    eth = ic.dot11_to_ethernet(_dot11(b"IPPAYLOAD", ethertype=0x0800))
    assert eth == b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + b"IPPAYLOAD"
    assert ic.dot11_to_ethernet(_dot11(b"x", qos=True))[14:] == b"x"   # QoS header length handled


@pytest.mark.parametrize("frame", [_dot11(b"x", protected=True), _mgmt(), b"\x08\x00short"])
def test_dot11_to_ethernet_drops_frames_without_readable_ip(frame):
    assert ic.dot11_to_ethernet(frame) is None


def test_detect_framing(tmp_path):
    w, e = tmp_path / "w", tmp_path / "e"
    _pcapng(w, [_dot11(b"x" * 40) for _ in range(5)])
    _pcapng(e, IP)
    assert ic.detect_framing(w) == "802.11"
    assert ic.detect_framing(e) == "ethernet"


def test_normalize_converts_wifi_and_drops_non_ip(tmp_path):
    frames = [_dot11(b"PAYLOAD%d" % i, seq=i) for i in range(5)] + [_dot11(b"ENC", protected=True), _mgmt()]
    src, dst = tmp_path / "w.pcapng", tmp_path / "e.pcap"
    _pcapng(src, frames, times=[1_000_000] * 7)
    info = ic.normalize(src, dst)
    assert info["framing"] == "802.11" and info["packets"] == 5 and info["frames_dropped_no_ip"] == 2
    out = list(ic.read_packets(dst))
    assert out[0] == (1.0, b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + b"PAYLOAD0")   # Ethernet, ts carried


def test_distinct_wifi_packets_with_the_same_ip_bytes_are_kept(tmp_path):
    # identical IP payload, different 802.11 sequence numbers: separate packets
    frames = [_dot11(b"SAME", seq=i) for i in range(10)]
    src, dst = tmp_path / "w.pcapng", tmp_path / "e.pcap"
    _pcapng(src, frames)
    info = ic.normalize(src, dst)
    assert not info["deduplicated"] and info["packets_kept"] == 10
    assert len(list(ic.read_packets(dst))) == 10


def test_a_non_wifi_capture_passes_through_with_its_link_type(tmp_path):
    # a Linux cooked (SLL, link type 113) capture: not Ethernet, not 802.11
    src, dst = tmp_path / "sll.pcap", tmp_path / "out.pcap"
    sll = [struct.pack(">HHH", 0, 1, 6) + b"\x00" * 10 + b"payload%d" % i for i in range(5)]
    with open(src, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 113))   # LINKTYPE_LINUX_SLL
        for i, p in enumerate(sll):
            f.write(struct.pack("<IIII", i, 0, len(p), len(p)) + p)
    info = ic.normalize(src, dst)
    assert info["framing"] == "ethernet" and info["frames_dropped_no_ip"] == 0
    assert dst.read_bytes() == src.read_bytes()        # untouched: link type 113 preserved for Zeek


def test_per_interface_timestamp_resolution(tmp_path):
    # two interfaces: iface 0 microsecond (default), iface 1 nanosecond (if_tsresol=9)
    p = tmp_path / "multi.pcapng"
    idb_us = _block(1, struct.pack("<HHI", 1, 0, 65535))
    idb_ns = _block(1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HH", 9, 1) + bytes([9, 0, 0, 0]))
    frame = _eth(b"x")
    epb0 = _block(6, struct.pack("<IIIII", 0, 0, 2_000_000, len(frame), len(frame)) + frame)   # iface0: 2.0s
    epb1 = _block(6, struct.pack("<IIIII", 1, 0, 2_000_000, len(frame), len(frame)) + frame)   # iface1: 0.002s
    with open(p, "wb") as f:
        f.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        f.write(idb_us + idb_ns + epb0 + epb1)
    assert [round(t, 6) for t, _ in ic.read_packets(p)] == [2.0, 0.002]


# ─── duplicate removal (inside normalize) ────────────────────────────────────

@pytest.mark.parametrize("writer", [_pcap, _pcapng])
def test_a_capture_full_of_copies_is_deduplicated(tmp_path, writer):
    src, dst = tmp_path / "src", tmp_path / "dst"
    writer(src, IP, repeat=2)                 # every record logged twice, as pktmon does per driver edge
    info = ic.normalize(src, dst)
    assert info["framing"] == "ethernet" and info["deduplicated"]
    assert info["duplicate_share"] == 0.5 and info["packets_kept"] == 10
    assert [d for _, d in ic.read_packets(dst)] == IP


def test_a_few_genuine_retransmissions_are_kept(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    _pcap(src, IP + [IP[-1]])                  # one repeat in 11 packets: under the 20% bar
    info = ic.normalize(src, dst)
    assert not info["deduplicated"] and info["packets_kept"] == 11


# ─── sensor ids, ledger, summary ─────────────────────────────────────────────

@pytest.mark.parametrize("bad", ["e2e-home", "Home-01", "a", "home_01", "x" * 33])
def test_sensor_ids_are_checked(bad):
    with pytest.raises(SystemExit):
        ic.check_sensor_id(bad)


def test_good_sensor_id():
    assert ic.check_sensor_id("home-01") == "home-01"


def test_ledger_records_what_was_sent(tmp_path, monkeypatch):
    monkeypatch.setattr(ic, "LEDGER_DIR", tmp_path)
    assert ic.read_ledger("home-01") == {}
    ic.record_sent("home-01", [{"sha256": "abc", "source": "day1.pcapng"}], 80, "q")
    ledger = ic.read_ledger("home-01")
    assert ledger["abc"]["source"] == "day1.pcapng" and ledger["abc"]["flows_published_in_run"] == 80
    assert "quality_override" not in ledger["abc"]
    assert ic.read_ledger("home-02") == {}


def test_summary():
    msgs = [{"ts": 0.0, "features": {"service": "ssl"}, "detections": [{"detector": "trw_scan"}]},
            {"ts": 3600.0, "features": {"service": "dns"}}]
    s = ic.summary(msgs)
    assert s["flows"] == 2 and s["from_utc"] == "1970-01-01 00:00" and s["to_utc"] == "1970-01-01 01:00"
    assert s["services"] == {"ssl": 1, "dns": 1} and s["scan_test_detections"] == 1
    assert ic.summary([]) == {"flows": 0}


# ─── building and sending ────────────────────────────────────────────────────

def _conn_log(path: Path, n: int) -> Path:
    from src.ingestion.zeek_parser import generate_test_conn_log
    generate_test_conn_log(str(path), n_rows=n)
    return path


def test_flow_cap_stops_while_building(tmp_path):
    log = _conn_log(tmp_path / "conn.log", 30)
    assert len(ic.build_messages([log], "home-01", max_flows=1000)) > 0
    with pytest.raises(ic.TooManyFlows, match="max-flows 5"):
        ic.build_messages([log], "home-01", max_flows=5)


def test_the_same_capture_twice_in_one_run_is_sent_once(tmp_path, monkeypatch, capsys):
    log = _conn_log(tmp_path / "conn.log", 10)
    cap = tmp_path / "day1.pcap"
    cap.write_bytes(b"x")
    monkeypatch.setattr(ic, "zeek_capture", lambda p: {"source": str(p), "sha256": "h", "packets": 1,
                                                       "duplicate_share": 0.0, "deduplicated": False,
                                                       "framing": "ethernet", "frames_dropped_no_ip": 0,
                                                       "conn_log": log})
    monkeypatch.setattr(ic, "LEDGER_DIR", tmp_path / "ledger")
    monkeypatch.setattr(ic.shutil, "which", lambda _: "docker")
    built = []
    real = ic.build_messages
    monkeypatch.setattr(ic, "build_messages", lambda logs, *a, **k: built.append(len(logs)) or real(logs, *a, **k))
    monkeypatch.setattr(ic.sys, "argv", ["ingest_capture.py", "--sensor", "home-01", str(cap), str(cap)])
    assert ic.main() == 0
    assert built == [1] and "already in this run" in capsys.readouterr().out


def test_quality_guard_flags_protected_rx_frames_and_one_way_443(tmp_path):
    frames = ([_dot11(b"TX%d" % i, seq=i, fromds=False, protected=False) for i in range(4)]
              + [_dot11(b"RX%d" % i, seq=i, fromds=True, protected=True) for i in range(6)])
    src, dst = tmp_path / "asym.pcapng", tmp_path / "out.pcap"
    _pcapng(src, frames)
    info = ic.normalize(src, dst)
    assert info["protected_frames_dropped"] == 6
    assert info["fromds_protected_share"] == 1.0
    issues = ic.check_capture_quality(info)
    assert len(issues) == 1 and "fromds=1" in issues[0]

    # Also catches conn.log where >80% of :443 flows lost inbound replies
    conn = tmp_path / "conn.log"
    header = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts\n"
    rows = [f"1.0\tU{i}\t10.0.0.1\t50000\t1.1.1.1\t443\tudp\tquic,ssl\t1.0\t100\t0\tS0\t3\t0\n" for i in range(25)]
    conn.write_text(header + "".join(rows), encoding="utf-8")
    issues_conn = ic.check_capture_quality({}, conn)
    assert len(issues_conn) == 1 and "port-443 flows have resp_pkts == 0" in issues_conn[0]


def test_main_blocks_asymmetric_capture_unless_overridden(tmp_path, monkeypatch, capsys):
    log = _conn_log(tmp_path / "conn.log", 10)
    cap = tmp_path / "day6.pcapng"
    cap.write_bytes(b"x")
    monkeypatch.setattr(ic, "zeek_capture", lambda p: {
        "source": str(p), "sha256": "h", "packets": 100, "duplicate_share": 0.0,
        "deduplicated": False, "framing": "802.11", "frames_dropped_no_ip": 200,
        "protected_frames_dropped": 200, "protected_data_share": 0.67, "fromds_protected_share": 1.0,
        "conn_log": log,
    })
    monkeypatch.setattr(ic, "LEDGER_DIR", tmp_path / "ledger")
    monkeypatch.setattr(ic.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(ic.sys, "argv", ["ingest_capture.py", "--sensor", "home-01", str(cap)])
    assert ic.main() == 1
    assert "QUALITY GUARD" in capsys.readouterr().out

    monkeypatch.setattr(ic.sys, "argv", ["ingest_capture.py", "--sensor", "home-01", "--allow-asymmetric", str(cap)])
    assert ic.main() == 0

    from types import SimpleNamespace
    import src.ingestion.sqs_publisher as sqs_mod

    class _FakePub:
        def publish(self, batch):
            return SimpleNamespace(successful=len(batch), failed=0)

    monkeypatch.setattr(ic, "queue_url", lambda: "https://sqs.example/q")
    monkeypatch.setattr(sqs_mod, "SQSPublisher", _FakePub)
    monkeypatch.setattr(ic.sys, "argv", ["ingest_capture.py", "--sensor", "home-01", "--allow-asymmetric", "--send", str(cap)])
    assert ic.main() == 0
    ledger = ic.read_ledger("home-01")
    assert ledger["h"]["quality_override"] is True
    assert len(ledger["h"]["quality_issues"]) >= 1
