"""scripts/ingest_capture.py: capture parsing, duplicate removal, sensor ids, ledger."""
import importlib.util
import struct
from pathlib import Path

import pytest

_spec_file = importlib.util.spec_from_file_location(
    "ingest_capture", Path(__file__).resolve().parents[1] / "scripts" / "ingest_capture.py")
ic = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(ic)


def _pcap(path: Path, packets, truncate_last: bool = False, repeat: int = 1) -> None:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, data in enumerate(packets):
            f.write((struct.pack("<IIII", i, 0, len(data), len(data)) + data) * repeat)
        if truncate_last:
            f.write(struct.pack("<IIII", 99, 0, 100, 100) + b"x" * 10)


def _block(btype: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    n = len(body) + 12
    return struct.pack("<II", btype, n) + body + struct.pack("<I", n)


def _pcapng(path: Path, packets, truncate_last: bool = False, repeat: int = 1) -> None:
    with open(path, "wb") as f:
        f.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        f.write(_block(1, struct.pack("<HHI", 1, 0, 65535)))
        for i, data in enumerate(packets):
            f.write(_block(6, struct.pack("<IIIII", 0, 0, i, len(data), len(data)) + data) * repeat)
        if truncate_last:
            f.write(_block(6, struct.pack("<IIIII", 0, 0, 9, 3, 3) + b"abc")[:-6])


PKTS = [bytes([i]) * (20 + i) for i in range(10)]


@pytest.mark.parametrize("writer", [_pcap, _pcapng])
def test_records_read_every_packet_and_stop_at_a_truncated_one(tmp_path, writer):
    p = tmp_path / "c"
    writer(p, PKTS, truncate_last=True)
    got = [d for _, d in ic.records(p) if d is not None]
    assert got == PKTS


@pytest.mark.parametrize("writer", [_pcap, _pcapng])
def test_a_capture_full_of_copies_is_deduplicated_to_the_original(tmp_path, writer):
    src, dst, ref = tmp_path / "src", tmp_path / "dst", tmp_path / "ref"
    writer(src, PKTS, repeat=2)                 # every record logged twice, as pktmon does per driver
    writer(ref, PKTS)
    info = ic.prepare(src, dst)
    assert info["deduplicated"] and info["duplicate_share"] == 0.5 and info["packets_kept"] == 10
    assert dst.read_bytes() == ref.read_bytes()


def test_a_few_genuine_retransmissions_are_kept(tmp_path):
    pkts = PKTS + [PKTS[-1]]                 # one repeat in 11 packets: under the 20% bar
    src, dst = tmp_path / "src", tmp_path / "dst"
    _pcap(src, pkts)
    info = ic.prepare(src, dst)
    assert not info["deduplicated"] and info["packets_kept"] == 11
    assert dst.read_bytes() == src.read_bytes()


def test_duplicates_are_only_looked_for_nearby():
    recs = [(b"r", p) for p in [b"a", b"b", b"c", b"a"]]
    flags = [d for _, _, d in ic.with_duplicate_flags(recs, window=2)]
    assert flags == [False, False, False, False]          # 'a' is 3 back: outside a window of 2
    flags = [d for _, _, d in ic.with_duplicate_flags(recs, window=3)]
    assert flags == [False, False, False, True]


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
    assert ic.read_ledger("home-02") == {}


def test_summary():
    msgs = [{"ts": 0.0, "features": {"service": "ssl"}, "detections": [{"detector": "trw_scan"}]},
            {"ts": 3600.0, "features": {"service": "dns"}}]
    s = ic.summary(msgs)
    assert s["flows"] == 2 and s["from_utc"] == "1970-01-01 00:00" and s["to_utc"] == "1970-01-01 01:00"
    assert s["services"] == {"ssl": 1, "dns": 1} and s["scan_test_detections"] == 1
    assert ic.summary([]) == {"flows": 0}
