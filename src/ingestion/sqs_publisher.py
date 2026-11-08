"""
src/ingestion/sqs_publisher.py

Publishes FLOW_FEATURES_V1 messages (see src/contracts.py) to either:
  - Local JSONL file  (DRIFT_ANCHOR_ENV="local", default)
  - AWS SQS queue     (DRIFT_ANCHOR_ENV="aws")

boto3 is never imported at module level — only inside the aws code path —
so this module is importable in local/test environments without boto3.

Environment variables
---------------------
  DRIFT_ANCHOR_ENV        "local" | "aws"            default: "local"
  DRIFT_ANCHOR_SQS_URL    SQS queue URL              required in aws mode
  DRIFT_ANCHOR_LOCAL_OUT  output JSONL path           default: data/processed/local_queue.jsonl
  DRIFT_ANCHOR_BATCH_SIZE SQS batch size (max 10)     default: 10
"""

from __future__ import annotations

import json
import logging
import math
import os
import sys
import uuid
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Allow running as a script from project root
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.ingestion.feature_extractor import FlowFeatureExtractor  # noqa: E402
from src.ingestion.scan_detector import ThresholdRandomWalk  # noqa: E402
from src.ingestion.zeek_parser import build_messages_from_conn_log  # noqa: E402

log = logging.getLogger(__name__)

# ─── Exceptions ───────────────────────────────────────────────────────────────

class ConfigurationError(Exception):
    """Raised when a required configuration value is missing or invalid."""


# ─── Configuration ────────────────────────────────────────────────────────────

def _env(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


def _read_config() -> dict[str, Any]:
    env        = _env("DRIFT_ANCHOR_ENV", "local").strip().lower()
    sqs_url    = _env("DRIFT_ANCHOR_SQS_URL", "")
    local_out  = _env("DRIFT_ANCHOR_LOCAL_OUT",
                      "data/processed/local_queue.jsonl")
    try:
        batch_size = int(_env("DRIFT_ANCHOR_BATCH_SIZE", "10"))
    except ValueError:
        batch_size = 10
    # SQS hard limit
    batch_size = max(1, min(batch_size, 10))

    return {
        "env":        env,
        "sqs_url":    sqs_url,
        "local_out":  Path(local_out),
        "batch_size": batch_size,
    }


# ─── Result type ──────────────────────────────────────────────────────────────

@dataclass
class PublishResult:
    successful: int = 0
    failed:     int = 0
    errors:     list[str] = field(default_factory=list)

    def __add__(self, other: "PublishResult") -> "PublishResult":
        return PublishResult(
            successful = self.successful + other.successful,
            failed     = self.failed     + other.failed,
            errors     = self.errors     + other.errors,
        )


# ─── JSON serialisation helper ────────────────────────────────────────────────

def _sanitize(value: Any) -> Any:
    """
    Replace float('inf'), float('-inf'), and float('nan') with None.

    These can appear in sload/dload for zero-duration flows despite the
    division guard in FlowFeatureExtractor, or in any downstream field.
    JSON does not support Infinity/NaN; replacing with None is the
    least-surprising choice for downstream consumers.
    """
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return None
    if isinstance(value, dict):
        return {k: _sanitize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(v) for v in value]
    return value


def _to_json(message: dict) -> str:
    """Serialise a message to JSON, sanitising non-finite floats at any depth."""
    return json.dumps(_sanitize(message), ensure_ascii=False, allow_nan=False)


# ─── SQSPublisher ─────────────────────────────────────────────────────────────

class SQSPublisher:
    """
    Publishes feature vectors to SQS (aws mode) or a local JSONL file
    (local mode). Mode is determined by DRIFT_ANCHOR_ENV at init time.

    Thread safety
    -------------
    Not thread-safe. Use one instance per process/worker.
    """

    def __init__(self) -> None:
        cfg = _read_config()
        self._mode       = cfg["env"]
        self._sqs_url    = cfg["sqs_url"]
        self._local_out  = cfg["local_out"]
        self._batch_size = cfg["batch_size"]
        self._sqs_client = None  # created lazily in aws mode

        if self._mode == "aws":
            if not self._sqs_url:
                raise ConfigurationError(
                    "DRIFT_ANCHOR_SQS_URL must be set when "
                    "DRIFT_ANCHOR_ENV='aws'. Got empty string."
                )
            # Import boto3 only here — never at module level
            try:
                import boto3  # noqa: F401 (imported for side-effect check)
                self._sqs_client = boto3.client("sqs")
            except ImportError as exc:
                raise ConfigurationError(
                    "boto3 is required in aws mode but is not installed. "
                    "Run: pip install boto3"
                ) from exc
            log.info(
                "SQSPublisher initialised in AWS mode — queue: %s  batch: %d",
                self._sqs_url, self._batch_size,
            )
            print(f"[sqs_publisher] mode=aws  queue={self._sqs_url}  "
                  f"batch_size={self._batch_size}")

        else:
            # local mode
            self._local_out.parent.mkdir(parents=True, exist_ok=True)
            log.info(
                "SQSPublisher initialised in LOCAL mode — output: %s",
                self._local_out,
            )
            print(f"[sqs_publisher] mode=local  output={self._local_out}")

    # ── Public interface ──────────────────────────────────────────────────────

    def publish(self, feature_vectors: list[dict]) -> PublishResult:
        """
        Publish a list of feature dicts.

        Parameters
        ----------
        feature_vectors : list[dict]
            Feature dicts as returned by FlowFeatureExtractor.extract().

        Returns
        -------
        PublishResult
            Counts of successful/failed messages and any error strings.
        """
        if not feature_vectors:
            return PublishResult()

        if self._mode == "aws":
            return self._publish_aws(feature_vectors)
        return self._publish_local(feature_vectors)

    def flush(self) -> None:
        """
        No-op in both modes.
        - local: file writes are line-buffered and immediately durable.
        - aws:   batching is handled inside publish().
        """

    # ── Local mode ────────────────────────────────────────────────────────────

    def _publish_local(self, feature_vectors: list[dict]) -> PublishResult:
        result = PublishResult()
        try:
            with open(self._local_out, "a", encoding="utf-8") as fh:
                for fv in feature_vectors:
                    try:
                        line = _to_json(fv)
                        fh.write(line + "\n")
                        result.successful += 1
                    except Exception as exc:
                        result.failed += 1
                        msg = f"JSON serialisation error: {exc}"
                        result.errors.append(msg)
                        log.warning(msg)
        except OSError as exc:
            # File-level failure — mark everything failed
            msg = f"Cannot write to local output {self._local_out}: {exc}"
            log.error(msg)
            result.failed  += len(feature_vectors)
            result.errors.append(msg)
        return result

    # ── AWS mode ──────────────────────────────────────────────────────────────

    def _publish_aws(self, feature_vectors: list[dict]) -> PublishResult:
        import boto3  # already checked at __init__; re-import is zero-cost

        result = PublishResult()
        # Split into batches of at most BATCH_SIZE (SQS max 10)
        for batch_start in range(0, len(feature_vectors), self._batch_size):
            batch = feature_vectors[batch_start: batch_start + self._batch_size]
            entries = []
            id_to_index: dict[str, int] = {}
            for i, fv in enumerate(batch):
                msg_id = str(uuid.uuid4()).replace("-", "")[:40]  # SQS ID limit
                try:
                    body = _to_json(fv)
                except Exception as exc:
                    result.failed += 1
                    result.errors.append(f"Serialisation error (idx {batch_start+i}): {exc}")
                    continue
                entries.append({
                    "Id":          msg_id,
                    "MessageBody": body,
                })
                id_to_index[msg_id] = i

            if not entries:
                continue

            try:
                response = self._sqs_client.send_message_batch(
                    QueueUrl = self._sqs_url,
                    Entries  = entries,
                )
            except Exception as exc:
                # Whole batch failed (network, auth, etc.)
                msg = f"SQS batch error: {exc}"
                log.error(msg)
                result.failed += len(entries)
                result.errors.append(msg)
                continue

            success_ids = {r["Id"] for r in response.get("Successful", [])}
            for r in response.get("Failed", []):
                result.failed += 1
                result.errors.append(
                    f"SQS message failed: Id={r['Id']}  "
                    f"Code={r.get('Code')}  Message={r.get('Message')}"
                )
            result.successful += len(success_ids)

        return result


# ─── Pipeline convenience function ────────────────────────────────────────────

def run_pipeline(
    conn_log_path: str | Path,
    extractor:  FlowFeatureExtractor | None = None,
    publisher:  SQSPublisher         | None = None,
    scan_detector: ThresholdRandomWalk | None = None,
) -> PublishResult:
    """
    Full pipeline: parse conn.log → extract features → publish.

    Parameters
    ----------
    conn_log_path : str or Path
        Path to a Zeek conn.log file.
    extractor : FlowFeatureExtractor or None
        Pre-initialised extractor (carries window state). Creates a fresh
        instance if None.
    publisher : SQSPublisher or None
        Pre-initialised publisher. Creates a new one (reads env vars) if None.
    scan_detector : ThresholdRandomWalk or None
        Per-source scan test (carries state across files, like the extractor).
        Creates a fresh instance if None.

    Returns
    -------
    PublishResult
        Aggregate result across all batches.
    """
    conn_log_path = Path(conn_log_path)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        if extractor is None:
            extractor = FlowFeatureExtractor()

    if publisher is None:
        publisher = SQSPublisher()
    if scan_detector is None:
        scan_detector = ThresholdRandomWalk()

    sensor_id = _env("DRIFT_ANCHOR_SENSOR_ID", "local")
    result = PublishResult()
    n_extracted = 0
    chunk: list[dict] = []
    # Stream in chunks so large logs are never fully held in memory.
    for message in build_messages_from_conn_log(conn_log_path, sensor_id, extractor=extractor,
                                                scan_detector=scan_detector):
        chunk.append(message)
        n_extracted += 1
        if len(chunk) >= 500:
            result = result + publisher.publish(chunk)
            chunk = []
    if chunk:
        result = result + publisher.publish(chunk)
    log.info("run_pipeline: extracted %d flow messages from %s",
             n_extracted, conn_log_path.name)

    log.info(
        "run_pipeline: published=%d  failed=%d  errors=%d",
        result.successful, result.failed, len(result.errors),
    )
    print(
        f"[run_pipeline] {conn_log_path.name}: "
        f"extracted={n_extracted}  "
        f"published={result.successful}  "
        f"failed={result.failed}"
    )
    if result.errors:
        for err in result.errors:
            log.warning("  publish error: %s", err)

    return result


# ─── Main block ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s  %(name)s  %(message)s")

    _log_path = sys.argv[1] if len(sys.argv) > 1 else "data/sample.conn.log"

    # Generate synthetic log if the file doesn't exist
    if not Path(_log_path).exists():
        from src.ingestion.zeek_parser import generate_test_conn_log
        print(f"[sqs_publisher] {_log_path} not found — generating synthetic log...")
        generate_test_conn_log(_log_path, n_rows=20)

    result = run_pipeline(_log_path)
    print(f"Published: {result.successful}  Failed: {result.failed}")
    if result.errors:
        for e in result.errors:
            print(f"  ERROR: {e}")
