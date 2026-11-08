"""Sensor-side message contract and real-Zeek header parsing."""
import json
import os
import warnings
from unittest.mock import patch

import pytest

from src.config import BASELINE_FEATURES
from src.contracts import (
    FLOW_FEATURES_V1,
    ContractError,
    build_flow_message,
    make_flow_id,
    validate_flow_message,
)
from src.ingestion.sqs_publisher import run_pipeline
from src.ingestion.zeek_parser import (
    build_messages_from_conn_log,
    generate_test_conn_log,
    parse_conn_log,
)

# Header exactly as Zeek writes it: "#separator" uses a space, every other
# header line uses the (tab) separator.
REAL_ZEEK_LOG = (
    "#separator \\x09\n"
    "#set_separator\t,\n"
    "#empty_field\t(empty)\n"
    "#unset_field\t-\n"
    "#path\tconn\n"
    "#open\t2026-11-07-12-00-00\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration"
    "\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval"
    "\tcount\tcount\tstring\tcount\tcount\n"
    "1791226826.451450\tCabc123\t10.0.0.5\t4444\t10.0.0.100\t22\ttcp\tssh\t0.05"
    "\t120\t0\tS0\t8\t0\n"
    "1791226827.000000\tCdef456\t10.0.0.6\t5555\t10.0.0.100\t80\ttcp\t-\t-"
    "\t-\t-\tREJ\t1\t1\n"
    "#close\t2026-11-07-13-00-00\n"
)


@pytest.fixture
def real_log(tmp_path):
    p = tmp_path / "conn.log"
    p.write_text(REAL_ZEEK_LOG, encoding="utf-8")
    return p


def test_tab_delimited_headers_parse(real_log):
    rows = list(parse_conn_log(real_log))
    assert len(rows) == 2
    assert rows[0]["uid"] == "Cabc123"
    assert rows[0]["id.orig_p"] == 4444
    assert rows[1]["service"] == "-"
    assert rows[1]["duration"] is None


def test_messages_carry_identity_and_all_features(real_log):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        msgs = list(build_messages_from_conn_log(real_log, sensor_id="lab-01"))
    assert len(msgs) == 2
    m = msgs[0]
    assert m["schema"] == FLOW_FEATURES_V1
    assert m["flow_id"] == "lab-01:Cabc123"
    assert (m["src_ip"], m["src_port"], m["dst_ip"], m["dst_port"]) == ("10.0.0.5", 4444, "10.0.0.100", 22)
    assert list(m["features"]) == BASELINE_FEATURES
    validate_flow_message(m)


def test_flow_id_falls_back_to_five_tuple():
    row = {"id.orig_h": "1.1.1.1", "id.orig_p": 1, "id.resp_h": "2.2.2.2", "id.resp_p": 2, "ts": 5.0}
    assert make_flow_id("s", row) == "s:1.1.1.1:1-2.2.2.2:2@5.000000"


@pytest.mark.parametrize("mutate", [
    lambda m: m.update(schema="other/v9"),
    lambda m: m.pop("flow_id"),
    lambda m: m.update(flow_id=""),
    lambda m: m.update(ts="yesterday"),
    lambda m: m.update(ts=float("nan")),
    lambda m: m.update(features=[1, 2]),
    lambda m: m.update(detections={"detector": "trw_scan"}),
    lambda m: m.update(detections=[{"verdict": "scanner"}]),
    lambda m: m.update(detections=[{"detector": ""}]),
    lambda m: m.update(detections=["trw_scan"]),
])
def test_validate_rejects_bad_messages(mutate):
    msg = build_flow_message({"uid": "C1", "ts": 1.0}, {"dur": 0.0}, sensor_id="s")
    mutate(msg)
    with pytest.raises(ContractError):
        validate_flow_message(msg)


def test_validate_rejects_non_object():
    with pytest.raises(ContractError):
        validate_flow_message([1])


def test_run_pipeline_publishes_contract_messages(tmp_path):
    log_path = tmp_path / "c.log"
    out_path = tmp_path / "out.jsonl"
    generate_test_conn_log(log_path, n_rows=5)
    env = {"DRIFT_ANCHOR_ENV": "local", "DRIFT_ANCHOR_LOCAL_OUT": str(out_path),
           "DRIFT_ANCHOR_SENSOR_ID": "ci"}
    with patch.dict(os.environ, env, clear=False), warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        result = run_pipeline(log_path)
    assert result.successful == 5
    for line in out_path.read_text(encoding="utf-8").splitlines():
        msg = validate_flow_message(json.loads(line))
        assert msg["flow_id"].startswith("ci:")
        assert set(msg["features"]) == set(BASELINE_FEATURES)


def test_detections_are_optional_and_validated():
    plain = build_flow_message({"uid": "C1", "ts": 1.0}, {"dur": 0.0}, sensor_id="s")
    assert "detections" not in plain  # older consumers see the same message
    validate_flow_message(plain)
    flagged = build_flow_message({"uid": "C1", "ts": 1.0}, {"dur": 0.0}, sensor_id="s",
                                 detections=[{"detector": "trw_scan", "src_ip": "10.0.0.66"}])
    assert validate_flow_message(flagged)["detections"][0]["detector"] == "trw_scan"
