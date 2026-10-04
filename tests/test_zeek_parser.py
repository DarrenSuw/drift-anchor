"""
tests/test_zeek_parser.py

Unit tests for src/ingestion/zeek_parser.py.
Run with:  python -m pytest tests/test_zeek_parser.py -v
"""

import warnings
from pathlib import Path

import pytest

from src.config import BASELINE_FEATURES
from src.ingestion.zeek_parser import (
    extract_from_conn_log,
    generate_test_conn_log,
    parse_conn_log,
)

# ─── Fixtures ─────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def synthetic_log(tmp_path_factory) -> Path:
    """Write a 20-row synthetic conn.log once and reuse across tests."""
    p = tmp_path_factory.mktemp("zeek") / "test.conn.log"
    generate_test_conn_log(p, n_rows=20)
    return p


@pytest.fixture(scope="module")
def parsed_rows(synthetic_log) -> list[dict]:
    """Parse the synthetic log once and reuse."""
    return list(parse_conn_log(synthetic_log))


@pytest.fixture(scope="module")
def extracted_features(synthetic_log) -> list[dict]:
    """Run the full pipeline on the synthetic log once and reuse."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        return extract_from_conn_log(synthetic_log)


# ─── Test 1: row count matches n_rows ─────────────────────────────────────────

def test_parse_row_count(parsed_rows):
    """
    generate_test_conn_log writes 20 data rows.
    parse_conn_log must yield exactly 20 dicts (header/close lines excluded).
    """
    assert len(parsed_rows) == 20, (
        f"Expected 20 rows, got {len(parsed_rows)}"
    )


# ─── Test 2: expected column keys present in parsed rows ──────────────────────

def test_parsed_row_keys(parsed_rows):
    """
    Every parsed row must contain at minimum the keys that the extractor
    requires: id.orig_h, id.resp_h, id.orig_p, id.resp_p, proto, service,
    conn_state. Additional Zeek columns are also expected.
    """
    required_keys = {
        "id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p",
        "proto", "service", "conn_state",
        "ts", "duration", "orig_bytes", "resp_bytes",
        "orig_pkts", "resp_pkts",
    }
    for i, row in enumerate(parsed_rows):
        missing = required_keys - set(row.keys())
        assert not missing, (
            f"Row {i} is missing keys: {sorted(missing)}"
        )


# ─── Test 3: service='-' passes through as '-', not None ─────────────────────

def test_service_dash_preserved(synthetic_log):
    """
    Zeek service='-' means 'unidentified service' — a valid category in the
    UNSW-NB15 schema. It must NOT be treated as the unset token and replaced
    with None.
    """
    rows = list(parse_conn_log(synthetic_log))
    dash_rows = [r for r in rows if r.get("service") == "-"]
    # The synthetic log is generated with ~30% '-' service — there should be some
    assert len(dash_rows) > 0, (
        "No rows with service='-' found. Check generate_test_conn_log."
    )
    for r in dash_rows:
        assert r["service"] == "-", (
            f"service='-' was replaced with {r['service']!r} instead of '-'"
        )


# ─── Test 4: duration='-' (unset) comes back as None ─────────────────────────

def test_unset_duration_becomes_none(tmp_path):
    """
    Write a one-row conn.log where duration is the unset token ('-').
    parse_conn_log must yield None for that field.
    """
    log_path = tmp_path / "unset_dur.conn.log"
    fields = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration",
        "orig_bytes", "resp_bytes", "conn_state",
        "missed_bytes", "history",
        "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
        "tunnel_parents",
    ]
    values = [
        "1704067200.0", "Ctest1234",
        "192.168.1.1", "12345",
        "10.0.0.1", "80",
        "tcp", "http", "-",     # ← duration is unset
        "500", "1500", "SF",
        "0", "ShADFafRr",
        "5", "600", "10", "1600",
        "-",
    ]
    with open(log_path, "w") as fh:
        fh.write("#separator \\x09\n")
        fh.write("#unset_field -\n")
        fh.write("#empty_field (empty)\n")
        fh.write("#fields " + " ".join(fields) + "\n")
        fh.write("\t".join(values) + "\n")

    rows = list(parse_conn_log(log_path))
    assert len(rows) == 1
    assert rows[0]["duration"] is None, (
        f"Expected duration=None for unset value, got {rows[0]['duration']!r}"
    )
    # service '-' must still be preserved even though duration '-' is None
    assert rows[0]["service"] == "http"


# ─── Test 5: extract output length and BASELINE_FEATURES coverage ─────────────

def test_extract_output_length_and_keys(extracted_features):
    """
    extract_from_conn_log must return one feature dict per successfully
    processed row. Each dict must contain all BASELINE_FEATURES keys.
    """
    assert len(extracted_features) == 20, (
        f"Expected 20 feature dicts, got {len(extracted_features)}"
    )
    for i, feat in enumerate(extracted_features):
        missing = set(BASELINE_FEATURES) - set(feat.keys())
        assert not missing, (
            f"Feature dict {i} missing BASELINE_FEATURES keys: {sorted(missing)}"
        )


# ─── Test 6: conn_state='SF' → state='FIN' in extract output ─────────────────

def test_sf_maps_to_fin_in_extract(tmp_path):
    """
    A conn.log row with conn_state='SF' must produce state='FIN'
    in the extracted feature dict.
    """
    log_path = tmp_path / "sf.conn.log"
    fields = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration",
        "orig_bytes", "resp_bytes", "conn_state",
        "missed_bytes", "history",
        "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
        "tunnel_parents",
    ]
    values = [
        "1704067200.0", "Ctest5678",
        "192.168.1.2", "54321",
        "10.0.0.2", "443",
        "tcp", "http", "1.5",
        "1000", "2000", "SF",   # ← conn_state = SF
        "0", "ShADFafRr",
        "8", "1100", "12", "2100",
        "-",
    ]
    with open(log_path, "w") as fh:
        fh.write("#separator \\x09\n")
        fh.write("#unset_field -\n")
        fh.write("#empty_field (empty)\n")
        fh.write("#fields " + " ".join(fields) + "\n")
        fh.write("\t".join(values) + "\n")

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        results = extract_from_conn_log(log_path)

    assert len(results) == 1
    assert results[0]["state"] == "FIN", (
        f"Expected state='FIN' for conn_state='SF', got '{results[0]['state']}'"
    )


# ─── Test 7: malformed row is skipped, stream continues ───────────────────────

def test_malformed_row_is_skipped(tmp_path):
    """
    A row with the wrong number of columns must be skipped with a warning;
    the subsequent valid row must still be yielded.
    """
    log_path = tmp_path / "malformed.conn.log"
    fields = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration",
        "orig_bytes", "resp_bytes", "conn_state",
        "missed_bytes", "history",
        "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
        "tunnel_parents",
    ]
    good_values = [
        "1704067200.0", "Cgood1234",
        "192.168.1.3", "11111",
        "10.0.0.3", "80",
        "tcp", "http", "0.5",
        "100", "200", "SF",
        "0", "ShADFafRr",
        "2", "120", "3", "220",
        "-",
    ]
    with open(log_path, "w") as fh:
        fh.write("#separator \\x09\n")
        fh.write("#unset_field -\n")
        fh.write("#empty_field (empty)\n")
        fh.write("#fields " + " ".join(fields) + "\n")
        # Row 1: too few columns (malformed)
        fh.write("bad\trow\twith\ttoo\tfew\tcolumns\n")
        # Row 2: valid
        fh.write("\t".join(good_values) + "\n")

    rows = list(parse_conn_log(log_path))
    assert len(rows) == 1, (
        f"Expected 1 valid row after skipping malformed row, got {len(rows)}"
    )
    assert rows[0]["uid"] == "Cgood1234"


# ─── Test 8: custom separator is respected ────────────────────────────────────

def test_custom_separator(tmp_path):
    """
    If #separator declares a non-tab separator (e.g. space), the parser
    must use it. (Edge case — Zeek almost always uses tab, but the spec
    requires we respect the header.)
    """
    log_path = tmp_path / "space_sep.conn.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p",
              "id.resp_h", "id.resp_p",
              "proto", "service", "duration",
              "orig_bytes", "resp_bytes", "conn_state",
              "missed_bytes", "history",
              "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
              "tunnel_parents"]
    values = ["1704067200.0", "Cspacesep",
              "1.2.3.4", "9999",
              "5.6.7.8", "80",
              "tcp", "dns", "0.1",
              "200", "400", "S0",
              "0", "-",
              "3", "220", "5", "420",
              "-"]
    with open(log_path, "w") as fh:
        fh.write("#separator \\x20\n")   # space
        fh.write("#unset_field -\n")
        fh.write("#empty_field (empty)\n")
        fh.write("#fields " + " ".join(fields) + "\n")
        # Use space as separator in data row
        fh.write(" ".join(values) + "\n")

    rows = list(parse_conn_log(log_path))
    assert len(rows) == 1, f"Expected 1 row with space separator, got {len(rows)}"
    assert rows[0]["id.orig_h"] == "1.2.3.4"
