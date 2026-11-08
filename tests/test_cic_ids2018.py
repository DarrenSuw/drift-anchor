"""scripts/cic_ids2018.py: ground truth for the cross-dataset evaluation."""
import importlib.util
import io
import struct
from datetime import datetime, timezone
from pathlib import Path

import pytest

_spec_file = importlib.util.spec_from_file_location(
    "cic_ids2018", Path(__file__).resolve().parents[1] / "scripts" / "cic_ids2018.py")
cic = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(cic)

VICTIM = "172.31.69.25"


def _utc(h, m, s=0):
    return datetime(2018, 2, 15, h, m, s, tzinfo=timezone.utc).timestamp()


def test_label_windows_come_from_the_csv_in_utc():
    csv_text = (
        "Dst Port,Protocol,Timestamp,Flow Duration,Label\n"
        "0,0,15/02/2018 08:25:18,1,Benign\n"
        "80,6,15/02/2018 09:27:42,1,DoS attacks-GoldenEye\n"
        "Dst Port,Protocol,Timestamp,Flow Duration,Label\n"   # repeated header rows occur
        "80,6,15/02/2018 10:02:59,1,DoS attacks-GoldenEye\n"
        "81,6,15/02/2018 10:00:00,1,DoS attacks-GoldenEye\n"
    )
    w = cic.parse_label_windows(io.StringIO(csv_text))
    assert list(w) == ["DoS attacks-GoldenEye"]
    g = w["DoS attacks-GoldenEye"]
    assert g["start"] == _utc(13, 27, 42) and g["end"] == _utc(14, 2, 59)  # CSV clock is UTC-4
    assert g["ports"] == [80, 81] and g["csv_flows"] == 3


def _flow(src, ts, dst=VICTIM, port=80):
    return {"src_ip": src, "dst_ip": dst, "dst_port": port, "ts": ts}


WINDOWS = {"DoS attacks-GoldenEye": {"start": _utc(13, 27), "end": _utc(14, 3), "ports": [80]},
           "DoS attacks-Slowloris": {"start": _utc(15, 0), "end": _utc(15, 42), "ports": [80]}}


def test_attackers_are_the_sources_that_dominate_the_window():
    rows = ([_flow("18.219.211.138", _utc(13, 30) + i) for i in range(500)]
            + [_flow("131.202.242.153", _utc(13, 31) + i) for i in range(8)]       # a benign client
            + [_flow("18.217.165.70", _utc(15, 10) + i) for i in range(300)]
            + [_flow("18.219.211.138", _utc(13, 30), dst="172.31.64.100")])        # not the victim
    found = cic.find_attackers(rows, VICTIM, WINDOWS)
    assert found == {"DoS attacks-GoldenEye": ["18.219.211.138"], "DoS attacks-Slowloris": ["18.217.165.70"]}


def test_labels_follow_the_attacker_and_the_window():
    attackers = {"DoS attacks-GoldenEye": ["18.219.211.138"], "DoS attacks-Slowloris": ["18.217.165.70"]}
    assert cic.assign_label(_flow("18.219.211.138", _utc(13, 40)), VICTIM, WINDOWS, attackers) == \
        ("DoS attacks-GoldenEye", True)
    # GoldenEye flows that start after the labelled window still come from the attacker.
    assert cic.assign_label(_flow("18.219.211.138", _utc(14, 15)), VICTIM, WINDOWS, attackers) == \
        ("DoS attacks-GoldenEye", False)
    assert cic.assign_label(_flow("131.202.242.153", _utc(13, 40)), VICTIM, WINDOWS, attackers) is None
    assert cic.assign_label(_flow("18.219.211.138", _utc(13, 40), dst="172.31.64.100"),
                            VICTIM, WINDOWS, attackers) is None


def test_one_attacker_across_windows_takes_the_window_it_falls_in():
    w = {"Brute Force -Web": {"start": _utc(14, 0), "end": _utc(15, 0), "ports": [80]},
         "SQL Injection": {"start": _utc(17, 0), "end": _utc(17, 30), "ports": [80]}}
    a = {"Brute Force -Web": ["18.218.115.60"], "SQL Injection": ["18.218.115.60"]}
    assert cic.assign_label(_flow("18.218.115.60", _utc(17, 10)), VICTIM, w, a) == ("SQL Injection", True)
    assert cic.assign_label(_flow("18.218.115.60", _utc(16, 0)), VICTIM, w, a) == ("Brute Force -Web", False)


@pytest.mark.parametrize("label, family", [
    ("DoS attacks-Hulk", "DoS"), ("Brute Force -XSS", "Exploits"), ("SQL Injection", "Exploits"),
    ("Brute Force -Web", "Exploits"), ("SSH-Bruteforce", None), ("FTP-BruteForce", None),
])
def test_nearest_unsw_family(label, family):
    assert cic.nearest_unsw_family(label) == family


def test_trim_pcap_drops_only_a_truncated_last_record(tmp_path):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    rec = struct.pack("<IIII", 1, 0, 4, 4) + b"abcd"
    truncated = struct.pack("<IIII", 2, 0, 10, 10) + b"xyz"
    src = tmp_path / "in.pcap"
    src.write_bytes(header + rec + rec + truncated)
    dst = tmp_path / "out.pcap"
    assert cic.trim_pcap(src, dst) == 2
    assert dst.read_bytes() == header + rec + rec


@pytest.mark.parametrize("ip, internal", [("172.31.64.103", True), ("10.0.0.1", True),
                                          ("77.72.82.72", False), ("not-an-ip", False)])
def test_is_internal(ip, internal):
    assert cic.is_internal(ip) is internal


def test_summary_keeps_development_and_confirmation_hosts_apart():
    def f(score):
        return {"score": {"m": score}, "type": {"m": "Exploits"}}
    attack_rows = {"DoS attacks-Hulk": [f(0.99), f(0.1)], "SSH-Bruteforce": [f(0.1)]}
    benign = {f"ordinary host a ({cic.DEVELOPMENT_DAY})": [f(0.99), f(0.1), f(0.1), f(0.1)],
              "ordinary host a (Wednesday-14-02-2018)": [f(0.1), f(0.1)],
              "victim 172.31.69.25 (Wednesday-14-02-2018), other traffic": [f(0.99)]}
    s = cic.summarise_model("m", attack_rows, benign, threshold=0.9)["summary"]
    assert (s["attack_detection"]["hits"], s["attack_detection"]["flows"]) == (1, 3)
    assert (s["in_scope_attack_detection"]["hits"], s["in_scope_attack_detection"]["flows"]) == (1, 2)
    assert s["ordinary_hosts_fpr_development"]["rate"] == 0.25
    assert s["ordinary_hosts_fpr_confirmation"]["rate"] == 0.0
    assert s["victims_other_traffic_fpr"]["rate"] == 1.0


def _block(btype, body, endian="<"):
    length = 12 + len(body)
    return struct.pack(endian + "II", btype, length) + body + struct.pack(endian + "I", length)


def test_trim_handles_pcapng_by_whole_blocks(tmp_path):
    """CIC-IDS2018's Friday captures are pcapng: trimming must keep every
    complete block, not misread them as classic pcap records."""
    shb = _block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + b"\x01\x00\x00\x00" + b"\xff" * 8)
    idb = _block(1, b"\x01\x00\x00\x00" + b"\x00\x00\x04\x00")
    epb = _block(6, b"\x00" * 20 + b"abcd")
    src = tmp_path / "in.pcapng"
    src.write_bytes(shb + idb + epb + epb + epb[:-6])  # last block cut short
    dst = tmp_path / "out.pcapng"
    assert cic.trim_pcap(src, dst) == 4
    assert dst.read_bytes() == shb + idb + epb + epb


def test_csv_time_reads_a_12_hour_clock_by_the_workday():
    """The schedule's 14:01 SSH brute force is written 02:01 in its CSV."""
    assert cic.csv_time("14/02/2018 02:01:21") == datetime(2018, 2, 14, 18, 1, 21, tzinfo=timezone.utc)
    assert cic.csv_time("14/02/2018 10:32:00") == datetime(2018, 2, 14, 14, 32, 0, tzinfo=timezone.utc)
    assert cic.csv_time("14/02/2018 14:01:00") == datetime(2018, 2, 14, 18, 1, 0, tzinfo=timezone.utc)


def test_label_window_ignores_a_few_stray_timestamps():
    rows = ["Dst Port,Protocol,Timestamp,Label"]
    rows += [f"80,6,22/02/2018 10:{m:02d}:00,SQL Injection" for m in range(15, 30) for _ in range(10)]
    rows += ["80,6,22/02/2018 09:00:00,SQL Injection"]  # one stray, hours early
    w = cic.parse_label_windows(io.StringIO("\n".join(rows) + "\n"))["SQL Injection"]
    assert w["start"] == datetime(2018, 2, 22, 14, 15, tzinfo=timezone.utc).timestamp()


def test_confirm_attackers_uses_the_schedule_and_checks_dominance():
    windows = {"Brute Force -Web": {}, "SSH-Bruteforce": {}}
    dominant = {"Brute Force -Web": ["13.58.42.57", "18.218.115.60"], "SSH-Bruteforce": []}
    attackers, check, unconfirmed = cic.confirm_attackers(windows, dominant)
    assert attackers == {"Brute Force -Web": ["18.218.115.60"], "SSH-Bruteforce": ["13.58.98.64"]}
    assert check == {"Brute Force -Web": True, "SSH-Bruteforce": False}  # schedule says so; capture disagrees
    assert unconfirmed == {"13.58.42.57"}


def test_schedule_windows_use_the_published_times_in_utc():
    csv_w = {"SQL Injection": {"start": 0.0, "end": 1.0, "ports": [80], "csv_flows": 34},
             "Unlisted": {"start": 5.0, "end": 6.0, "ports": [80], "csv_flows": 1}}
    w = cic.schedule_windows("Thursday-22-02-2018", csv_w)
    assert w["SQL Injection"]["start"] == datetime(2018, 2, 22, 20, 15, tzinfo=timezone.utc).timestamp()
    assert w["SQL Injection"]["end"] == datetime(2018, 2, 22, 20, 29, 59, tzinfo=timezone.utc).timestamp()
    assert w["SQL Injection"]["ports"] == [80]
    assert w["Unlisted"]["start"] == 5.0  # not in the schedule: CSV window kept
    assert csv_w["SQL Injection"]["start"] == 0.0  # input untouched


def test_service_shares():
    flows = [{"service": "ssl"}] * 3 + [{"service": "dns"}]
    assert cic.service_shares(flows) == {"ssl": 0.75, "dns": 0.25}
    assert cic.service_shares([]) == {}


class _Done:
    def __init__(self, rc):
        self.returncode, self.stderr = rc, "boom"


def test_zeek_output_appears_only_after_success(tmp_path, monkeypatch):
    pcap = tmp_path / "victim.pcap"
    pcap.write_bytes(b"")
    out = tmp_path / "victim"

    def fake_run(args, **kw):  # docker run ... -w /d/<dir> ...
        workdir = tmp_path / args[args.index("-w") + 1].split("/")[-1]
        (workdir / "conn.log").write_text("#fields\tts\n")
        return _Done(0 if fake_run.ok else 1)

    fake_run.ok = False
    monkeypatch.setattr(cic.subprocess, "run", fake_run)
    with pytest.raises(SystemExit):
        cic.zeek(pcap, out)
    assert not out.exists()  # a failed run leaves nothing a later fetch would trust

    fake_run.ok = True
    assert cic.zeek(pcap, out) == out / "conn.log"
    assert (out / "conn.log").exists() and not (tmp_path / "victim.partial").exists()
