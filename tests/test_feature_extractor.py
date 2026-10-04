"""
tests/test_feature_extractor.py

Unit tests for FlowFeatureExtractor.
Run with:  python -m pytest tests/test_feature_extractor.py -v
"""

import pytest
from src.config import BASELINE_FEATURES
from src.ingestion.feature_extractor import FlowFeatureExtractor, ZEEK_STATE_MAP


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _make_row(**overrides) -> dict:
    """
    Build a minimal valid Zeek conn.log row. All required fields are present;
    callers can override any field via kwargs.
    """
    base = {
        "id.orig_h":   "192.168.1.1",
        "id.resp_h":   "10.0.0.1",
        "id.orig_p":   12345,
        "id.resp_p":   80,
        "proto":       "tcp",
        "service":     "http",
        "conn_state":  "SF",
        "duration":    1.0,
        "orig_bytes":  500,
        "resp_bytes":  1500,
        "orig_pkts":   5,
        "resp_pkts":   10,
    }
    base.update(overrides)
    return base


# ─── Test 1: ct_srv_src counts correctly before window is full ───────────────

def test_ct_srv_src_counts_before_window_full():
    """
    Feed 5 identical (src_ip, service) flows. The 6th flow should see
    ct_srv_src == 5 (the 5 prior flows in the deque).
    """
    extractor = FlowFeatureExtractor()
    row = _make_row()

    for _ in range(5):
        extractor.extract(row)

    result = extractor.extract(row)
    assert result["ct_srv_src"] == 5, (
        f"Expected ct_srv_src=5 after 5 prior flows, got {result['ct_srv_src']}"
    )


# ─── Test 2: ct_srv_src caps at 100 when window overflows ────────────────────

def test_ct_srv_src_capped_at_window_size():
    """
    Feed 101 flows with the same (src_ip, service). The 102nd flow should
    see ct_srv_src == 100 (deque maxlen=100, oldest entry evicted).
    """
    extractor = FlowFeatureExtractor()
    row = _make_row()

    for _ in range(101):
        extractor.extract(row)

    result = extractor.extract(row)
    assert result["ct_srv_src"] == 100, (
        f"Expected ct_srv_src=100 after 101 prior flows (window cap), "
        f"got {result['ct_srv_src']}"
    )


# ─── Test 3: no division by zero when dur=0 ──────────────────────────────────

def test_no_division_by_zero_on_zero_duration():
    """
    A flow with duration=0 must not raise. sload and sinpkt must be 0.
    """
    extractor = FlowFeatureExtractor()
    row = _make_row(duration=0, orig_pkts=0, resp_pkts=0)
    result = extractor.extract(row)

    assert result["sload"]  == 0.0, f"Expected sload=0, got {result['sload']}"
    assert result["dload"]  == 0.0, f"Expected dload=0, got {result['dload']}"
    assert result["sinpkt"] == 0.0, f"Expected sinpkt=0, got {result['sinpkt']}"
    assert result["dinpkt"] == 0.0, f"Expected dinpkt=0, got {result['dinpkt']}"
    assert result["smean"]  == 0.0, f"Expected smean=0, got {result['smean']}"
    assert result["dmean"]  == 0.0, f"Expected dmean=0, got {result['dmean']}"


# ─── Test 4: missing required field raises ValueError ────────────────────────

def test_missing_required_field_raises():
    """
    A row missing 'service' must raise ValueError with a clear message.
    """
    extractor = FlowFeatureExtractor()
    row = _make_row()
    del row["service"]

    with pytest.raises(ValueError, match="service"):
        extractor.extract(row)


# ─── Test 5: all BASELINE_FEATURES keys present in output ────────────────────

def test_all_baseline_features_present():
    """
    extract() output must contain every key in config.BASELINE_FEATURES.
    """
    extractor = FlowFeatureExtractor()
    result = extractor.extract(_make_row())

    missing = set(BASELINE_FEATURES) - set(result.keys())
    assert not missing, (
        f"extract() output is missing BASELINE_FEATURES keys: {sorted(missing)}"
    )


# ─── Test 6: conn_state='SF' maps to state='FIN' ────────────────────────────

def test_conn_state_sf_maps_to_fin():
    """
    Zeek conn_state='SF' must produce state='FIN' per ZEEK_STATE_MAP.
    """
    extractor = FlowFeatureExtractor()
    result = extractor.extract(_make_row(conn_state="SF"))
    assert result["state"] == "FIN", (
        f"Expected state='FIN' for conn_state='SF', got '{result['state']}'"
    )


# ─── Test 7: unknown conn_state maps to 'no' (fallback) ─────────────────────

def test_unknown_conn_state_maps_to_no():
    """
    Zeek conn_state values not in ZEEK_STATE_MAP must fall back to 'no'.
    """
    extractor = FlowFeatureExtractor()
    result = extractor.extract(_make_row(conn_state="UNKNOWN_STATE"))
    assert result["state"] == "no", (
        f"Expected state='no' for unknown conn_state, got '{result['state']}'"
    )


# ─── Test 8: reset() clears all window state ─────────────────────────────────

def test_reset_clears_window_state():
    """
    After feeding flows and calling reset(), ct_srv_src must restart from 0.
    """
    extractor = FlowFeatureExtractor()
    row = _make_row()

    for _ in range(10):
        extractor.extract(row)

    extractor.reset()
    result = extractor.extract(row)
    assert result["ct_srv_src"] == 0, (
        f"Expected ct_srv_src=0 after reset(), got {result['ct_srv_src']}"
    )


# ─── Test 9: different src_ip + service keys are independent ─────────────────

def test_different_keys_are_independent():
    """
    ct_srv_src for (src_a, service_x) must not be affected by flows with
    (src_b, service_x) or (src_a, service_y).
    """
    extractor = FlowFeatureExtractor()

    for _ in range(5):
        extractor.extract(_make_row(
            **{"id.orig_h": "1.1.1.1", "service": "http"}
        ))
    for _ in range(3):
        extractor.extract(_make_row(
            **{"id.orig_h": "2.2.2.2", "service": "http"}
        ))
    for _ in range(7):
        extractor.extract(_make_row(
            **{"id.orig_h": "1.1.1.1", "service": "dns"}
        ))

    result = extractor.extract(_make_row(
        **{"id.orig_h": "1.1.1.1", "service": "http"}
    ))
    assert result["ct_srv_src"] == 5, (
        f"Expected ct_srv_src=5 for (1.1.1.1, http), got {result['ct_srv_src']}"
    )


# ─── Test 10: ct_state_ttl groups by (state, dttl) ──────────────────────────

def test_ct_state_ttl_groups_by_state_and_dttl():
    """
    ct_state_ttl counts flows matching the current (state, dttl) pair.
    Flows with different dttl must not be counted.
    """
    extractor = FlowFeatureExtractor()

    # 4 flows with conn_state=SF (state=FIN), dttl=64
    for _ in range(4):
        extractor.extract(_make_row(conn_state="SF", dttl=64))

    # 3 flows with conn_state=S0 (state=INT), dttl=64 — different state key
    for _ in range(3):
        extractor.extract(_make_row(conn_state="S0", dttl=64))

    # 2 flows with conn_state=SF, dttl=128 — different dttl key
    for _ in range(2):
        extractor.extract(_make_row(conn_state="SF", dttl=128))

    result = extractor.extract(_make_row(conn_state="SF", dttl=64))
    assert result["ct_state_ttl"] == 4, (
        f"Expected ct_state_ttl=4 for (FIN, 64), got {result['ct_state_ttl']}"
    )


# ─── Test 11: zero-TTL collapse is happening as documented ───────────────────

def test_ct_state_ttl_zero_ttl_collapse():
    """
    In the Zeek conn.log-only path, sttl and dttl are not provided and
    default to 0. This means ALL flows with the same conn_state collapse to
    the window key (state, 0, 0), regardless of what their 'real' TTL would
    have been in the original Argus data.

    Test: feed 10 flows with the same conn_state but WITHOUT sttl/dttl
    (simulating the Zeek path where TTL is unavailable). The 11th flow
    should see ct_state_ttl == 10, confirming the zero-TTL collapse is
    working as documented — all 10 prior flows share the same (state, 0, 0)
    bucket.

    This is the EXPECTED behaviour, not a bug. It is documented in
    MODULE_NOTES section 3 (ct_state_ttl ZERO-TTL COLLAPSE) and warned
    at extractor initialization.
    """
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        extractor = FlowFeatureExtractor()

    # 10 flows, same conn_state=SF, no sttl/dttl in row (both default to 0)
    for _ in range(10):
        extractor.extract(_make_row(conn_state="SF"))
        # Note: _make_row does NOT include sttl or dttl, so both → 0.0
        # In a real Zeek path, this is always the case unless you enrich
        # with packet-capture data.

    result = extractor.extract(_make_row(conn_state="SF"))
    assert result["ct_state_ttl"] == 10, (
        f"Expected ct_state_ttl=10 (zero-TTL collapse: all 10 flows share "
        f"key (FIN, 0, 0)), got {result['ct_state_ttl']}. "
        f"If this is < 10, the collapse is not working as documented."
    )

