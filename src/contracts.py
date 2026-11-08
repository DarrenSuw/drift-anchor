"""
Versioned message contracts shared by the sensor and the cloud scorer.

Keep this module free of project imports (no src.config): it is packaged
into the Lambda as a top-level module and imported by the sensor as
src.contracts.

FLOW_FEATURES_V1 — one SQS message per Zeek connection, produced at the
sensor (where the stateful ct_* windows live) and consumed by the scorer:

    {
      "schema":            "drift-anchor/flow-features/v1",
      "flow_id":           "<sensor_id>:<zeek uid>",
      "sensor_id":         "lab-01",
      "ts":                1791226826.451450,      # Zeek conn start, epoch s
      "src_ip": "10.0.0.5", "src_port": 4444,
      "dst_ip": "10.0.0.100", "dst_port": 22,
      "proto":             "tcp",
      "extractor_version": "zeek-conn/v2",
      "features":          { <39 raw BASELINE_FEATURES values> },
      "detections":        [ {"detector": "trw_scan", ...} ]   # optional
    }

`detections` (optional, added without a schema bump: older messages simply
lack it) carries verdicts of stateful sensor-side detectors that see a
source across flows, which a per-flow model cannot. It is present only on
the flow where a detector fired; see src/ingestion/scan_detector.py.

Feature values are RAW (unencoded, unscaled) exactly as FlowFeatureExtractor
emits them; the scorer's inference bundle applies training transforms.
"""
from __future__ import annotations

import math
from typing import Any, Mapping

FLOW_FEATURES_V1 = "drift-anchor/flow-features/v1"
EXTRACTOR_VERSION = "zeek-conn/v2"  # v2: Argus-verified formulas, global ct_* window

# Sensor ids with this prefix carry synthetic test traffic (scripts/e2e_check.py,
# run after every deploy). The scorer handles it exactly like real traffic, so
# the check exercises the real pipeline, but it never pages anyone and never
# counts toward metrics, drift or observed precision.
SYNTHETIC_SENSOR_PREFIX = "e2e-"

_REQUIRED = {
    "schema": str,
    "flow_id": str,
    "sensor_id": str,
    "ts": (int, float),
    "features": dict,
}


def is_synthetic_sensor(sensor_id: Any) -> bool:
    return str(sensor_id or "").startswith(SYNTHETIC_SENSOR_PREFIX)


class ContractError(ValueError):
    """Message does not conform to its declared contract."""


def make_flow_id(sensor_id: str, zeek_row: Mapping[str, Any]) -> str:
    """Stable per-connection id: Zeek uid when present, else 5-tuple + ts."""
    uid = zeek_row.get("uid")
    if uid:
        return f"{sensor_id}:{uid}"
    return (
        f"{sensor_id}:{zeek_row.get('id.orig_h')}:{zeek_row.get('id.orig_p')}"
        f"-{zeek_row.get('id.resp_h')}:{zeek_row.get('id.resp_p')}"
        f"@{float(zeek_row.get('ts') or 0):.6f}"
    )


def build_flow_message(
    zeek_row: Mapping[str, Any],
    features: Mapping[str, Any],
    sensor_id: str,
    detections: list[dict] | None = None,
) -> dict[str, Any]:
    """Wrap one extracted feature dict with the identity of its connection."""
    message = {
        "schema": FLOW_FEATURES_V1,
        "flow_id": make_flow_id(sensor_id, zeek_row),
        "sensor_id": sensor_id,
        "ts": float(zeek_row.get("ts") or 0.0),
        "src_ip": zeek_row.get("id.orig_h"),
        "src_port": zeek_row.get("id.orig_p"),
        "dst_ip": zeek_row.get("id.resp_h"),
        "dst_port": zeek_row.get("id.resp_p"),
        "proto": zeek_row.get("proto"),
        "extractor_version": EXTRACTOR_VERSION,
        "features": dict(features),
    }
    if detections:
        message["detections"] = list(detections)
    return message


def validate_flow_message(message: Any) -> dict[str, Any]:
    """Structural validation. Feature completeness is checked by the bundle."""
    if not isinstance(message, dict):
        raise ContractError("message is not a JSON object")
    if message.get("schema") != FLOW_FEATURES_V1:
        raise ContractError(f"unsupported schema {message.get('schema')!r}")
    for key, typ in _REQUIRED.items():
        if not isinstance(message.get(key), typ) or isinstance(message.get(key), bool):
            raise ContractError(f"field {key!r} missing or wrong type")
    if not message["flow_id"]:
        raise ContractError("empty flow_id")
    if not math.isfinite(float(message["ts"])):
        raise ContractError("non-finite ts")
    detections = message.get("detections", [])
    if not isinstance(detections, list) or not all(
            isinstance(d, dict) and isinstance(d.get("detector"), str) and d["detector"]
            for d in detections):
        raise ContractError("detections must be a list of objects with a 'detector' name")
    return message
