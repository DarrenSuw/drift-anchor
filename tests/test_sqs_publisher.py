"""
tests/test_sqs_publisher.py

Unit tests for src/ingestion/sqs_publisher.py.
All tests run in local mode — no AWS credentials required.
Run with:  python -m pytest tests/test_sqs_publisher.py -v
"""

import json
import os
import sys
import warnings
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# ─── Force local mode before any import of sqs_publisher ─────────────────────
# SQSPublisher reads env vars at __init__ time (not at import time), so we
# set the env var before each test that creates an instance.  The module-level
# import is safe regardless.

from src.config import BASELINE_FEATURES
from src.ingestion.sqs_publisher import (
    ConfigurationError,
    PublishResult,
    SQSPublisher,
    _to_json,
    run_pipeline,
)
from src.ingestion.zeek_parser import generate_test_conn_log


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _make_feature_vector(**overrides) -> dict:
    """Build a minimal feature dict with all BASELINE_FEATURES keys."""
    fv = {k: 0.0 for k in BASELINE_FEATURES}
    # Set categorical fields to string defaults
    fv["proto"]   = "tcp"
    fv["service"] = "http"
    fv["state"]   = "FIN"
    fv.update(overrides)
    return fv


def _local_publisher(tmp_path: Path, env_override: dict | None = None) -> tuple[SQSPublisher, Path]:
    """
    Create a SQSPublisher in local mode pointing to a temp JSONL file.
    Returns (publisher, output_path).
    """
    out = tmp_path / "queue.jsonl"
    env = {
        "DRIFT_ANCHOR_ENV":       "local",
        "DRIFT_ANCHOR_LOCAL_OUT": str(out),
    }
    if env_override:
        env.update(env_override)
    with patch.dict(os.environ, env, clear=False):
        pub = SQSPublisher()
    return pub, out


# ─── Test 1: publish() writes correct line count ─────────────────────────────

def test_publish_writes_correct_line_count(tmp_path):
    """5 feature vectors → 5 lines in the JSONL file."""
    pub, out = _local_publisher(tmp_path)
    vectors = [_make_feature_vector() for _ in range(5)]
    result = pub.publish(vectors)

    assert result.successful == 5, f"Expected 5 successful, got {result.successful}"
    assert result.failed == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5, f"Expected 5 lines in JSONL, got {len(lines)}"


# ─── Test 2: each written line is valid JSON with all BASELINE_FEATURES keys ──

def test_published_lines_are_valid_json_with_full_keys(tmp_path):
    """Every JSONL line must be parseable and contain all BASELINE_FEATURES keys."""
    pub, out = _local_publisher(tmp_path)
    vectors = [_make_feature_vector() for _ in range(3)]
    pub.publish(vectors)

    for i, line in enumerate(out.read_text(encoding="utf-8").splitlines()):
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            pytest.fail(f"Line {i} is not valid JSON: {exc}\n  {line!r}")

        missing = set(BASELINE_FEATURES) - set(data.keys())
        assert not missing, (
            f"Line {i} missing BASELINE_FEATURES keys: {sorted(missing)}"
        )


# ─── Test 3: float('inf') in sload is written as null, not an error ──────────

def test_inf_sload_serialised_as_null(tmp_path):
    """
    float('inf') must become JSON null, not raise a serialisation error.
    This can happen in sload/dload for edge-case zero-duration flows.
    """
    pub, out = _local_publisher(tmp_path)
    fv = _make_feature_vector(sload=float("inf"), dload=float("nan"))
    result = pub.publish([fv])

    assert result.successful == 1, f"Expected success, got errors: {result.errors}"
    data = json.loads(out.read_text(encoding="utf-8").strip())
    assert data["sload"] is None, (
        f"Expected sload=null for inf value, got {data['sload']!r}"
    )
    assert data["dload"] is None, (
        f"Expected dload=null for nan value, got {data['dload']!r}"
    )


# ─── Test 4: publish() with empty list returns zero-result, writes nothing ────

def test_publish_empty_list(tmp_path):
    """Empty list → PublishResult(0, 0, []) and no file created."""
    pub, out = _local_publisher(tmp_path)
    result = pub.publish([])

    assert result.successful == 0
    assert result.failed == 0
    assert result.errors == []
    # File should not have been created (or be empty if it was)
    if out.exists():
        assert out.read_text() == "", "Expected empty file for zero vectors"


# ─── Test 5: run_pipeline produces correct JSONL row count ───────────────────

def test_run_pipeline_produces_correct_row_count(tmp_path):
    """
    run_pipeline on a 15-row synthetic conn.log must produce 15 JSONL lines.
    """
    log_path = tmp_path / "test.conn.log"
    out_path = tmp_path / "pipeline_out.jsonl"
    generate_test_conn_log(log_path, n_rows=15)

    env = {
        "DRIFT_ANCHOR_ENV":       "local",
        "DRIFT_ANCHOR_LOCAL_OUT": str(out_path),
    }
    with patch.dict(os.environ, env, clear=False):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            result = run_pipeline(log_path)

    assert result.successful == 15, (
        f"Expected 15 published rows, got {result.successful}"
    )
    lines = out_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 15, f"Expected 15 JSONL lines, got {len(lines)}"


# ─── Test 6: consecutive publish() calls append, not overwrite ───────────────

def test_publish_appends_not_overwrites(tmp_path):
    """
    Calling publish() twice must produce cumulative lines, not reset the file.
    """
    pub, out = _local_publisher(tmp_path)
    pub.publish([_make_feature_vector() for _ in range(3)])
    pub.publish([_make_feature_vector() for _ in range(4)])

    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 7, (
        f"Expected 7 cumulative lines after two publish() calls, got {len(lines)}"
    )


# ─── Test 7: ConfigurationError in aws mode without SQS URL ──────────────────

def test_aws_mode_missing_sqs_url_raises_config_error(tmp_path):
    """
    DRIFT_ANCHOR_ENV='aws' with empty DRIFT_ANCHOR_SQS_URL must raise
    ConfigurationError at __init__ time. boto3 is mocked to avoid
    requiring real AWS credentials.
    """
    env = {
        "DRIFT_ANCHOR_ENV":     "aws",
        "DRIFT_ANCHOR_SQS_URL": "",   # ← explicitly empty
    }
    # Mock boto3 so we don't need it installed
    mock_boto3 = MagicMock()
    with patch.dict(os.environ, env, clear=False):
        with patch.dict(sys.modules, {"boto3": mock_boto3}):
            with pytest.raises(ConfigurationError, match="DRIFT_ANCHOR_SQS_URL"):
                SQSPublisher()


# ─── Test 8: PublishResult addition ──────────────────────────────────────────

def test_publish_result_addition():
    """PublishResult supports __add__ for aggregating batch results."""
    r1 = PublishResult(successful=3, failed=1, errors=["err1"])
    r2 = PublishResult(successful=5, failed=0, errors=[])
    r3 = r1 + r2
    assert r3.successful == 8
    assert r3.failed == 1
    assert r3.errors == ["err1"]


# ─── Test 9: _to_json sanitises all non-finite floats ────────────────────────

def test_to_json_sanitises_non_finite():
    """_to_json must handle inf, -inf, and nan in any field."""
    fv = {"a": float("inf"), "b": float("-inf"), "c": float("nan"), "d": 1.5}
    result = json.loads(_to_json(fv))
    assert result["a"] is None
    assert result["b"] is None
    assert result["c"] is None
    assert result["d"] == pytest.approx(1.5)


# ─── Test 10: flush() is a no-op and does not raise ──────────────────────────

def test_flush_is_noop(tmp_path):
    """flush() must return without error in local mode."""
    pub, _ = _local_publisher(tmp_path)
    pub.flush()   # should not raise
