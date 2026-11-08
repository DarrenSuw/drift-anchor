"""Threshold Random Walk: the sequential scan test on the sensor."""
import math

import pytest

from src.ingestion.scan_detector import ThresholdRandomWalk, handshake_outcome
from src.ingestion.zeek_parser import build_messages_from_conn_log


def _row(dst_port, state, *, src="10.0.0.66", dst="10.0.0.5", ts=1000.0, proto="tcp"):
    return {"id.orig_h": src, "id.resp_h": dst, "id.resp_p": dst_port,
            "conn_state": state, "proto": proto, "ts": ts}


@pytest.mark.parametrize("state, outcome", [
    ("SF", True), ("S1", True), ("RSTO", True), ("RSTR", True),
    ("REJ", False), ("S0", False), ("RSTOS0", False), ("SH", False),
    ("OTH", None),  # mid-stream pickup: no handshake seen
])
def test_handshake_outcome_from_zeek_conn_state(state, outcome):
    assert handshake_outcome(_row(80, state)) is outcome


def test_non_tcp_is_not_a_trial():
    assert handshake_outcome(_row(53, "S0", proto="udp")) is None


def test_four_failed_first_contacts_declare_a_scanner():
    """Paper defaults: each failure multiplies the likelihood ratio by 4, so
    the walk crosses beta/alpha = 99 on the fourth (4^3 = 64 < 99 <= 256)."""
    trw = ThresholdRandomWalk()
    assert [trw.observe(_row(p, "REJ")) for p in (1, 2, 3)] == [None, None, None]
    hit = trw.observe(_row(4, "REJ"))
    assert hit["detector"] == "trw_scan" and hit["src_ip"] == "10.0.0.66"
    assert hit["first_contacts"] == 4 and hit["failed_first_contacts"] == 4
    assert hit["log_likelihood_ratio"] == pytest.approx(4 * math.log(4), abs=1e-4)
    assert hit["threshold"] == pytest.approx(math.log(99), abs=1e-4)


def test_only_first_contacts_count():
    """Retrying one closed port is not a scan: it is one trial, not many."""
    trw = ThresholdRandomWalk()
    assert all(trw.observe(_row(22, "REJ", ts=1000 + i)) is None for i in range(50))


def test_a_busy_benign_client_is_never_flagged():
    """Mostly-successful first contacts, with an occasional closed port, keep
    walking back to 'benign' (the walk restarts there)."""
    trw = ThresholdRandomWalk()
    hits = [trw.observe(_row(1000 + i, "REJ" if i % 5 == 0 else "SF", ts=1000 + i))
            for i in range(2000)]
    assert not any(hits)


def test_one_scan_is_one_detection_until_the_cooldown_ends():
    trw = ThresholdRandomWalk(cooldown_s=600)
    hits = [trw.observe(_row(p, "REJ", ts=1000 + p * 0.01)) for p in range(1, 1025)]
    assert sum(1 for h in hits if h) == 1
    later = [trw.observe(_row(p, "REJ", ts=2000 + p * 0.01)) for p in range(2000, 2010)]
    assert sum(1 for h in later if h) == 1  # same source scanning again, after the cooldown


def test_a_full_contact_set_never_turns_retries_into_scan_evidence():
    """Undecided walk (success, failure, ...) fills the set; four attempts at
    one new closed port afterwards are one trial, not four."""
    trw = ThresholdRandomWalk(max_contacts=4)
    for p, state in zip((1, 2, 3, 4), ("SF", "REJ", "SF", "REJ")):
        assert trw.observe(_row(p, state)) is None
    assert [trw.observe(_row(999, "REJ", ts=1000 + i)) for i in range(4)] == [None] * 4
    assert len(trw._sources["10.0.0.66"].contacted) <= 4


def test_sources_are_independent_and_bounded():
    trw = ThresholdRandomWalk(max_sources=2)
    for src in ("a", "b", "c"):
        trw.observe(_row(1, "REJ", src=src))
    assert len(trw._sources) == 2  # oldest source forgotten


def test_idle_source_starts_over():
    trw = ThresholdRandomWalk(idle_s=60)
    for p in (1, 2, 3):
        trw.observe(_row(p, "REJ", ts=1000))
    assert trw.observe(_row(4, "REJ", ts=5000)) is None  # earlier failures expired


def test_rejects_parameters_that_cannot_separate_the_hypotheses():
    with pytest.raises(ValueError):
        ThresholdRandomWalk(theta0=0.2, theta1=0.8)
    with pytest.raises(ValueError):
        ThresholdRandomWalk(alpha=0.5, beta=0.4)


def _conn_log(path, rows):
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service",
              "duration", "orig_bytes", "resp_bytes", "conn_state", "missed_bytes", "history",
              "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents"]
    lines = ["#separator \\x09", "#unset_field -", "#empty_field (empty)", "#path conn",
             "#fields\t" + "\t".join(fields)]
    for i, (port, state) in enumerate(rows):
        lines.append("\t".join(map(str, [1000 + i * 0.01, f"C{i}", "10.0.0.66", 40000, "10.0.0.5", port,
                                         "tcp", "-", "0.0001", 0, 0, state, 0, "Sr", 1, 44, 1, 40, "-"])))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_sensor_attaches_the_detection_to_the_triggering_flow(tmp_path):
    log = _conn_log(tmp_path / "conn.log", [(p, "REJ") for p in range(1, 11)])
    messages = list(build_messages_from_conn_log(log, "lab-01"))
    flagged = [i for i, m in enumerate(messages) if m.get("detections")]
    assert flagged == [3]  # the fourth failed first contact, once
    assert messages[3]["detections"][0]["detector"] == "trw_scan"
    assert "detections" not in messages[0]  # absent, not empty, on ordinary flows
