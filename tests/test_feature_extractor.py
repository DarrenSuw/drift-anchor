"""FlowFeatureExtractor: Argus-parity formulas and the global last-100 ct_* window."""
import pytest

from src.config import BASELINE_FEATURES, LIVE_FEATURES
from src.ingestion.feature_extractor import ZEEK_GAP_FEATURES, FlowFeatureExtractor, argus_state


def _row(**overrides) -> dict:
    base = {
        "id.orig_h": "192.168.1.1", "id.resp_h": "10.0.0.1",
        "id.orig_p": 12345, "id.resp_p": 80,
        "proto": "tcp", "service": "http", "conn_state": "SF",
        "duration": 2.0, "orig_pkts": 5, "resp_pkts": 9,
        "orig_bytes": 300, "resp_bytes": 1200,
        "orig_ip_bytes": 500, "resp_ip_bytes": 1800,
    }
    base.update(overrides)
    return base


def test_all_baseline_features_present():
    assert set(BASELINE_FEATURES) <= set(FlowFeatureExtractor().extract(_row()))


def test_live_features_are_not_zero_filled():
    assert not set(LIVE_FEATURES) & set(ZEEK_GAP_FEATURES)


def test_argus_formulas():
    f = FlowFeatureExtractor().extract(_row())
    assert f["sbytes"] == 500 and f["dbytes"] == 1800          # IP-level bytes
    assert f["smean"] == 100 and f["dmean"] == 200
    assert f["sload"] == pytest.approx((500 - 100) * 8 / 2.0)
    assert f["dload"] == pytest.approx((1800 - 200) * 8 / 2.0)
    assert f["sinpkt"] == pytest.approx(2.0 * 1000 / 4)           # ms
    assert f["dinpkt"] == pytest.approx(2.0 * 1000 / 8)


def test_payload_bytes_fallback_when_ip_bytes_absent():
    row = _row()
    del row["orig_ip_bytes"], row["resp_ip_bytes"]
    f = FlowFeatureExtractor().extract(row)
    assert f["sbytes"] == 300 and f["dbytes"] == 1200


def test_zero_duration_and_single_packet_are_safe():
    f = FlowFeatureExtractor().extract(_row(duration=0, orig_pkts=1, resp_pkts=0,
                                            resp_ip_bytes="-"))
    assert f["sload"] == f["dload"] == f["sinpkt"] == f["dinpkt"] == 0.0
    assert f["dmean"] == 0.0


def test_ct_includes_current_flow():
    assert FlowFeatureExtractor().extract(_row())["ct_srv_src"] == 1


def test_ct_counts_matching_flows():
    ex = FlowFeatureExtractor()
    for _ in range(4):
        ex.extract(_row())
    ex.extract(_row(**{"id.orig_h": "2.2.2.2"}))
    f = ex.extract(_row())
    assert f["ct_srv_src"] == 5        # 4 prior + current, same (src, service)
    assert f["ct_dst_ltm"] == 6        # every flow went to 10.0.0.1
    assert f["ct_src_ltm"] == 5


def test_ct_window_is_global_last_100():
    ex = FlowFeatureExtractor()
    for _ in range(50):
        ex.extract(_row())
    for i in range(99):                 # unrelated flows push the old ones out
        ex.extract(_row(**{"id.orig_h": f"9.9.{i // 250}.{i % 250}", "id.resp_h": "8.8.8.8"}))
    assert ex.extract(_row())["ct_srv_src"] == 1


def test_ct_never_exceeds_window():
    ex = FlowFeatureExtractor()
    for _ in range(500):
        f = ex.extract(_row())
    assert f["ct_srv_src"] == 100 and f["ct_dst_src_ltm"] == 100


def test_reset_clears_window():
    ex = FlowFeatureExtractor()
    for _ in range(10):
        ex.extract(_row())
    ex.reset()
    assert ex.extract(_row())["ct_srv_src"] == 1


@pytest.mark.parametrize("proto,conn_state,resp_pkts,expected", [
    ("tcp", "SF", 5, "FIN"),
    ("tcp", "S1", 3, "CON"),
    ("tcp", "S0", 0, "REQ"),
    ("tcp", "REJ", 1, "RST"),
    ("udp", "SF", 2, "CON"),
    ("udp", "S0", 0, "INT"),
    ("arp", "-", 0, "INT"),
    ("tcp", "WEIRD", 0, "REQ"),
])
def test_argus_state(proto, conn_state, resp_pkts, expected):
    assert argus_state(proto, conn_state, resp_pkts) == expected


def test_missing_required_field_raises():
    row = _row()
    del row["service"]
    with pytest.raises(ValueError, match="service"):
        FlowFeatureExtractor().extract(row)
