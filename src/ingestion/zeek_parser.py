"""
src/ingestion/zeek_parser.py

Reads Zeek conn.log files (TSV format) and feeds each row to
FlowFeatureExtractor.extract(), producing BASELINE_FEATURES-compatible dicts.

Zeek conn.log format
--------------------
Lines beginning with '#' are metadata/header lines:
  #separator \\x09    (field delimiter — typically tab)
  #set_separator ,
  #empty_field (empty)
  #unset_field -
  #path conn
  #open  <timestamp>
  #fields ts uid id.orig_h ...
  #types  time string addr ...
  #close <timestamp>

Data rows are tab-separated with the columns declared in #fields.

Design principles
-----------------
- Single-row parse errors never crash the stream (log and skip).
- 'service' field '-' is a valid category; it is NOT treated as unset.
- All other fields with the #unset_field token become None.
- #empty_field token becomes None for all fields.
- Runnable standalone: python -m src.ingestion.zeek_parser <path>
"""

from __future__ import annotations

import logging
import random
import sys
import warnings
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterator

# Allow running as a script from project root
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.config import BASELINE_FEATURES  # noqa: E402
from src.ingestion.feature_extractor import FlowFeatureExtractor  # noqa: E402

log = logging.getLogger(__name__)

# ─── Type-cast registry ───────────────────────────────────────────────────────
# Fields that must be cast to float after parsing.
_FLOAT_FIELDS = frozenset({
    "ts", "duration",
    "orig_bytes", "resp_bytes",
    "orig_ip_bytes", "resp_ip_bytes",
    "orig_pkts", "resp_pkts",
})

# Fields that must be cast to int.
_INT_FIELDS = frozenset({
    "id.orig_p", "id.resp_p",
})

# Fields where the Zeek unset token ('-') is a valid value — do NOT replace.
_PRESERVE_UNSET = frozenset({"service"})

# Standard Zeek conn.log fields produced by extract_from_conn_log that the
# extractor needs. Extra columns are passed through unchanged.
_EXTRACTOR_REQUIRED = {
    "id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p",
    "proto", "service", "conn_state",
}


# ─── 1. TSV parser ────────────────────────────────────────────────────────────

def _split_header(body: str) -> tuple[str, str, str]:
    """Split a '#tag<space-or-tab>value' header body into (tag, sep, value)."""
    space, tab = body.find(" "), body.find("\t")
    cuts = [i for i in (space, tab) if i >= 0]
    if not cuts:
        return body, "", ""
    i = min(cuts)
    return body[:i], body[i], body[i + 1:]


def parse_conn_log(path: str | Path) -> Iterator[dict[str, Any]]:
    """
    Parse a Zeek conn.log TSV file and yield one dict per data row.

    Header lines (starting with '#') are consumed to extract the field list,
    separator, unset-field token, and empty-field token. The #close line is
    silently skipped.

    Parameters
    ----------
    path : str or Path
        Path to the Zeek conn.log file.

    Yields
    ------
    dict
        One dict per data row. Keys are Zeek field names (e.g. 'id.orig_h').
        Values are type-cast where applicable; None where the field was unset
        or empty (except 'service', where '-' passes through as-is).

    Notes
    -----
    - Single-row parse errors are logged as warnings; the row is skipped.
    - The stream never raises on malformed rows.
    """
    path = Path(path)
    separator   = "\t"       # Zeek default; overridden by #separator header
    unset_field = "-"        # Zeek default; overridden by #unset_field header
    empty_field = "(empty)"  # Zeek default; overridden by #empty_field header
    fields: list[str] = []

    try:
        fh = open(path, "r", encoding="utf-8", errors="replace")
    except OSError as exc:
        raise OSError(f"Cannot open conn.log: {path}: {exc}") from exc

    with fh:
        for raw_line in fh:
            line = raw_line.rstrip("\n\r")

            # ── Header / metadata lines ────────────────────────────────────
            if line.startswith("#"):
                # Real Zeek output writes "#separator \x09" with a space and
                # every later header ("#fields\tts\tuid...") with the
                # separator itself, so split the tag on either.
                tag, _, rest = _split_header(line[1:])
                if tag == "separator":
                    # Value is like '\x09' — decode escape sequences
                    try:
                        separator = bytes(rest, "utf-8").decode("unicode_escape")
                    except Exception:
                        separator = "\t"
                elif tag == "unset_field":
                    unset_field = rest
                elif tag == "empty_field":
                    empty_field = rest
                elif tag == "fields":
                    fields = rest.split()
                # skip #types, #path, #open, #close, #set_separator, etc.
                continue

            if not fields:
                log.warning("Data row encountered before #fields header — skipping.")
                continue

            # ── Data row ──────────────────────────────────────────────────
            try:
                row = _parse_row(line, fields, separator, unset_field,
                                 empty_field)
            except Exception as exc:
                log.warning("Row parse error (%s) — skipping row: %r", exc, line[:120])
                continue

            yield row


def _parse_row(
    line: str,
    fields: list[str],
    separator: str,
    unset_field: str,
    empty_field: str,
) -> dict[str, Any]:
    """
    Split one data line into a typed dict.

    Raises
    ------
    ValueError
        If the column count does not match the #fields header.
    """
    values = line.split(separator)
    if len(values) != len(fields):
        raise ValueError(
            f"Column count mismatch: expected {len(fields)}, got {len(values)}"
        )

    row: dict[str, Any] = {}
    for field, raw in zip(fields, values):
        row[field] = _cast(field, raw, unset_field, empty_field)
    return row


def _cast(
    field: str,
    raw: str,
    unset_field: str,
    empty_field: str,
) -> Any:
    """
    Apply type casting rules for a single field value.

    Rules (in priority order):
    1. empty_field token → None for all fields.
    2. unset_field token → None for most fields;
       pass through as-is for fields in _PRESERVE_UNSET (i.e. 'service').
    3. Float / int fields → cast, propagate None on failure.
    4. Everything else → str.
    """
    if raw == empty_field:
        return None

    if raw == unset_field:
        if field in _PRESERVE_UNSET:
            return raw   # '-' is a valid service category
        return None

    if field in _FLOAT_FIELDS:
        try:
            return float(raw)
        except ValueError:
            return None

    if field in _INT_FIELDS:
        try:
            return int(raw)
        except ValueError:
            try:
                return int(float(raw))
            except ValueError:
                return None

    return raw   # str passthrough


# ─── 2. Pipeline function ─────────────────────────────────────────────────────

def build_messages_from_conn_log(
    path: str | Path,
    sensor_id: str,
    extractor: FlowFeatureExtractor | None = None,
    scan_detector: "ThresholdRandomWalk | None" = None,
) -> Iterator[dict[str, Any]]:
    """
    Parse a conn.log and yield one FLOW_FEATURES_V1 message per connection.

    Streams row by row (no full-file materialisation). Rows the extractor
    rejects are logged and skipped. Pass a long-lived extractor and scan
    detector to keep their state (ct_* windows, per-source walks) across
    files. A detection rides on the flow that triggered it.
    """
    from src.contracts import build_flow_message
    from src.ingestion.scan_detector import ThresholdRandomWalk

    if scan_detector is None:
        scan_detector = ThresholdRandomWalk()

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        if extractor is None:
            extractor = FlowFeatureExtractor()

    for row in parse_conn_log(path):
        try:
            features = extractor.extract(row)
        except Exception as exc:
            log.warning("Extraction skipped (%s)", exc)
            continue
        detection = scan_detector.observe(row)
        yield build_flow_message(row, features, sensor_id=sensor_id,
                                 detections=[detection] if detection else None)


def extract_from_conn_log(
    path: str | Path,
    extractor: FlowFeatureExtractor | None = None,
) -> list[dict[str, Any]]:
    """
    Parse a Zeek conn.log and extract BASELINE_FEATURES-compatible feature
    dicts for every row.

    Parameters
    ----------
    path : str or Path
        Path to the conn.log file.
    extractor : FlowFeatureExtractor or None
        A pre-initialised extractor (carries window state). If None, a fresh
        instance is created. Pass an existing extractor to accumulate window
        state across multiple log files.

    Returns
    -------
    list of dict
        One feature dict per successfully processed row. Rows that fail
        validation or extraction are skipped; a summary is logged.
    """
    path = Path(path)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        if extractor is None:
            extractor = FlowFeatureExtractor()

    results: list[dict] = []
    skip_reasons: dict[str, int] = defaultdict(int)
    n_parsed = 0

    for row in parse_conn_log(path):
        n_parsed += 1
        try:
            features = extractor.extract(row)
            results.append(features)
        except ValueError as exc:
            reason = str(exc).split(":")[0]  # first clause only
            skip_reasons[reason] += 1
            log.debug("Extraction skipped (%s)", exc)
        except Exception as exc:
            skip_reasons[type(exc).__name__] += 1
            log.warning("Unexpected extraction error: %s", exc)

    n_ok      = len(results)
    n_skipped = n_parsed - n_ok

    log.info(
        "extract_from_conn_log: %s | parsed=%d  extracted=%d  skipped=%d",
        path.name, n_parsed, n_ok, n_skipped,
    )
    if skip_reasons:
        for reason, count in sorted(skip_reasons.items(), key=lambda x: -x[1]):
            log.info("  skip reason (%dx): %s", count, reason)

    print(
        f"[zeek_parser] {path.name}: "
        f"parsed={n_parsed}  extracted={n_ok}  skipped={n_skipped}"
    )
    if skip_reasons:
        for reason, count in sorted(skip_reasons.items(), key=lambda x: -x[1]):
            print(f"  skip reason ({count}x): {reason}")

    return results


# ─── 3. Synthetic test log generator ─────────────────────────────────────────

def generate_test_conn_log(path: str | Path, n_rows: int = 20) -> None:
    """
    Write a syntactically valid Zeek conn.log TSV with n_rows of realistic
    synthetic data. Suitable as a unit-test fixture.

    The generated file uses:
      - Mixed proto: tcp / udp / icmp
      - Mixed conn_state: SF / S0 / REJ / S1
      - Mixed service: http / dns / - (the '-' case is important for testing)
      - Realistic numeric ranges for duration, byte counts, packet counts
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    rng = random.Random(42)  # deterministic fixture

    # Zeek field names — order matches a real conn.log
    fields = [
        "ts", "uid",
        "id.orig_h", "id.orig_p",
        "id.resp_h", "id.resp_p",
        "proto", "service", "duration",
        "orig_bytes", "resp_bytes",
        "conn_state", "missed_bytes", "history",
        "orig_pkts", "orig_ip_bytes",
        "resp_pkts", "resp_ip_bytes",
        "tunnel_parents",
    ]

    protos      = ["tcp"] * 6 + ["udp"] * 3 + ["icmp"]
    services    = ["http"] * 4 + ["dns"] * 3 + ["-"] * 3
    conn_states = ["SF"] * 5 + ["S0"] * 2 + ["REJ"] + ["S1"]
    src_ips     = [f"192.168.1.{i}" for i in range(1, 11)]
    dst_ips     = [f"10.0.0.{i}"    for i in range(1, 11)]

    sep = "\t"

    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        # Zeek header block
        fh.write("#separator \\x09\n")
        fh.write("#set_separator ,\n")
        fh.write("#empty_field (empty)\n")
        fh.write("#unset_field -\n")
        fh.write("#path conn\n")
        fh.write("#open 2024-01-01-00-00-00\n")
        fh.write("#fields " + " ".join(fields) + "\n")
        fh.write(
            "#types time string addr port addr port enum string "
            "interval count count string count string "
            "count count count count set[string]\n"
        )

        for i in range(n_rows):
            ts        = 1704067200.0 + i * 0.5
            uid       = f"C{''.join(rng.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=16))}"
            src_ip    = rng.choice(src_ips)
            src_port  = rng.randint(1024, 65535)
            dst_ip    = rng.choice(dst_ips)
            proto     = rng.choice(protos)
            service   = rng.choice(services)
            dur       = round(rng.uniform(0.001, 5.0), 6)
            ob        = rng.randint(50, 50000)
            rb        = rng.randint(50, 50000)
            state     = rng.choice(conn_states)
            missed    = 0
            history   = "ShADFafRr" if proto == "tcp" else "-"
            op        = rng.randint(1, 50)
            oib       = ob + rng.randint(20, 200)
            rp        = rng.randint(1, 50)
            rib       = rb + rng.randint(20, 200)

            # Destination port: well-known ports by service
            dst_port_map = {"http": 80, "dns": 53}
            dst_port = dst_port_map.get(service, rng.randint(1, 1024))

            row_values = [
                f"{ts:.6f}", uid,
                src_ip, str(src_port),
                dst_ip, str(dst_port),
                proto, service, f"{dur:.6f}",
                str(ob), str(rb),
                state, str(missed), history,
                str(op), str(oib),
                str(rp), str(rib),
                "-",   # tunnel_parents = unset
            ]

            fh.write(sep.join(row_values) + "\n")

        fh.write("#close 2024-01-01-00-00-10\n")

    log.info("generate_test_conn_log: wrote %d rows to %s", n_rows, path)


# ─── 4. Main block ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s  %(name)s  %(message)s")

    _path = sys.argv[1] if len(sys.argv) > 1 else "data/sample.conn.log"

    # If the path doesn't exist, generate a synthetic one for demonstration
    if not Path(_path).exists():
        print(f"[zeek_parser] {_path} not found — generating synthetic log...")
        generate_test_conn_log(_path, n_rows=20)

    results = extract_from_conn_log(_path)
    print(f"\nExtracted {len(results)} feature vectors")

    if results:
        print("\nSample feature vector (first row):")
        for k, v in results[0].items():
            print(f"  {k}: {v}")
