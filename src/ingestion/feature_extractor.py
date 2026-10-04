"""
src/ingestion/feature_extractor.py

Stateful feature extraction from Zeek conn.log flows.
Produces feature dicts whose keys exactly match config.BASELINE_FEATURES.

Design constraints
------------------
- Importable and testable without Zeek, SQS, or any network dependency.
- Input  : one parsed Zeek conn.log row as a plain Python dict.
- Output : one feature dict with all BASELINE_FEATURES keys present.
- State  : sliding deques for ct_* window reconstruction (bounded memory).
"""

from __future__ import annotations

import sys
import warnings
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

# Allow running as a script from project root without installing the package
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from src.config import BASELINE_FEATURES, CT_FEATURES  # noqa: E402

# ─── Zeek conn_state → UNSW-NB15 / Argus state vocabulary ───────────────────
# These mappings are APPROXIMATE. Argus and Zeek use different state machines:
#   Zeek  : models each side of the TCP handshake independently
#   Argus  : produces a single per-flow state string
# The mapping below preserves the dominant semantics (FIN=clean close,
# RST=reset/rejected, CON=mid-stream, INT=no response, no=other).
# Review this table before deploying the live pipeline.
ZEEK_STATE_MAP: dict[str, str] = {
    "SF":     "FIN",   # Normal connection, both sides FIN'd cleanly
    "S0":     "INT",   # SYN seen, no reply (connection attempt)
    "REJ":    "RST",   # SYN replied with RST
    "S1":     "CON",   # Connection established, not finished
    "OTH":    "no",    # No SYN, mid-stream traffic only
    "RSTO":   "RST",   # Originator sent RST
    "RSTR":   "RST",   # Responder sent RST
    "SHR":    "RST",   # Responder sent RST after SYN
    "SH":     "FIN",   # Originator sent SYN+FIN (half-close, treated as FIN)
    "RSTOS0": "RST",   # RST after SYN with no response
    "RSTRH":  "RST",   # RST to half-open connection
    "S2":     "CON",   # Connection established, originator FIN sent but not ACK'd
    "S3":     "CON",   # Connection established, responder FIN sent but not ACK'd
    "S4":     "CON",   # Connection established, both sent FIN but not ACK'd
    "SHSR":   "RST",   # Responder sent SYN+RST
    "-":      "no",    # No state logged
}

# Required Zeek conn.log fields — missing any of these raises ValueError
_REQUIRED_ZEEK_FIELDS = {
    "id.orig_h",   # source IP
    "id.resp_h",   # destination IP
    "id.orig_p",   # source port
    "id.resp_p",   # destination port
    "proto",
    "service",
    "conn_state",
}

# ─── Deque size matches Argus windowing ───────────────────────────────────────
_WINDOW_SIZE = 100


class FlowFeatureExtractor:
    """
    Stateful extractor that converts Zeek conn.log rows into UNSW-NB15-schema
    feature dicts, including sliding-window ct_* reconstruction.

    Thread safety
    -------------
    Not thread-safe. Use one instance per consumer/worker.

    Memory bound
    ------------
    Each deque is capped at _WINDOW_SIZE=100 entries. Number of distinct
    deque keys grows with the cardinality of (src_ip, dst_ip, service,
    sport, dport, state, dttl) combinations seen. For bounded-memory
    operation in long-running pipelines, call reset() periodically or
    restrict to short time windows externally.
    """

    def __init__(self) -> None:
        self.reset()
        # Warn once at initialization about ct_state_ttl zero-TTL collapse.
        # In the Zeek-only path, sttl and dttl both default to 0 (ZEEK_GAP),
        # so the window key (state, sttl=0, dttl=0) collapses ALL flows with
        # the same state into a single bucket regardless of their actual TTL.
        # This differs from the training-data semantics where different TTL
        # values produced distinct buckets. Distribution shift is expected.
        warnings.warn(
            "ct_state_ttl window keyed on zeroed TTL fields (sttl=0, dttl=0) "
            "in the Zeek conn.log path — expect distribution shift vs training "
            "data. Enrich zeek_row with 'sttl'/'dttl' from packet capture to "
            "restore per-TTL-bucket semantics.",
            UserWarning,
            stacklevel=2,
        )

    # ─── Public interface ─────────────────────────────────────────────────────

    def extract(self, zeek_row: dict[str, Any]) -> dict[str, float | int | str]:
        """
        Extract a BASELINE_FEATURES-compatible feature dict from one Zeek
        conn.log row.

        Parameters
        ----------
        zeek_row : dict
            Parsed Zeek conn.log row. Expected keys documented in
            _REQUIRED_ZEEK_FIELDS. Optional keys: 'duration', 'orig_bytes',
            'resp_bytes', 'orig_pkts', 'resp_pkts', 'orig_ip_bytes',
            'resp_ip_bytes'. Missing optional keys default to 0.

        Returns
        -------
        dict with all keys in config.BASELINE_FEATURES.

        Raises
        ------
        ValueError
            If any required field is absent from zeek_row.
        """
        self._validate(zeek_row)

        # ── Window key fields (internal use only — NOT output features) ───────
        # id.orig_h, id.resp_h, id.orig_p, id.resp_p are required fields used
        # exclusively as deque grouping keys for ct_* window reconstruction.
        # They are deliberately excluded from the output feature dict because
        # IP addresses and port numbers are identifiers, not flow-behaviour
        # signals (see config.DROP_ALWAYS). Do not add them to the output dict.
        src_ip   = zeek_row["id.orig_h"]
        dst_ip   = zeek_row["id.resp_h"]
        src_port = str(zeek_row["id.orig_p"])
        dst_port = str(zeek_row["id.resp_p"])
        proto    = str(zeek_row.get("proto", "-")).lower()
        service  = str(zeek_row.get("service", "-")) or "-"
        conn_state = str(zeek_row.get("conn_state", "-"))

        # ── Tier A: conn-native numerics ──────────────────────────────────────
        dur    = float(zeek_row.get("duration",      0) or 0)
        sbytes = float(zeek_row.get("orig_bytes",    0) or 0)
        dbytes = float(zeek_row.get("resp_bytes",    0) or 0)
        spkts  = float(zeek_row.get("orig_pkts",     0) or 0)
        dpkts  = float(zeek_row.get("resp_pkts",     0) or 0)

        sload  = (sbytes * 8 / dur) if dur > 0 else 0.0   # bits/sec
        dload  = (dbytes * 8 / dur) if dur > 0 else 0.0
        smean  = (sbytes / spkts)   if spkts > 0 else 0.0
        dmean  = (dbytes / dpkts)   if dpkts > 0 else 0.0
        sinpkt = (dur / spkts)      if spkts > 0 else 0.0  # sec/pkt
        dinpkt = (dur / dpkts)      if dpkts > 0 else 0.0

        # ── Tier A: categorical ───────────────────────────────────────────────
        state = ZEEK_STATE_MAP.get(conn_state, "no")

        # ── Tier B: HTTP log (ZEEK_GAP — filled from http.log join, default 0)
        # ZEEK_GAP: trans_depth requires Zeek http.log joined on uid.
        # In this implementation we default to 0 for conn.log-only flows.
        # Pass 'trans_depth' and 'response_body_len' in zeek_row if your
        # pipeline enriches with http.log before calling extract().
        trans_depth       = float(zeek_row.get("trans_depth",       0) or 0)
        response_body_len = float(zeek_row.get("response_body_len", 0) or 0)

        # ── Tier B: packet-level (ZEEK_GAP — no direct conn.log equivalent) ──
        # ZEEK_GAP: sttl/dttl require packet-level capture (Zeek packet filter
        # or custom script). Confirmed Worms simulation artifact in UNSW-NB15
        # (see train_baseline.py Worms feature profile). Default: 0.
        sttl  = float(zeek_row.get("sttl", 0) or 0)
        dttl  = float(zeek_row.get("dttl", 0) or 0)

        # ZEEK_GAP: sloss/dloss = retransmitted/dropped packets. Not directly
        # available in conn.log. Zeek weird.log may carry some info but is not
        # reliable. Default: 0; monitor for drift vs training distribution.
        sloss = float(zeek_row.get("sloss", 0) or 0)
        dloss = float(zeek_row.get("dloss", 0) or 0)

        # ZEEK_GAP: swin/dwin = TCP window size. Not in Zeek conn.log by default;
        # requires Zeek's conn-add-header script or packet-level hook. Default: 0.
        swin  = float(zeek_row.get("swin", 0) or 0)
        dwin  = float(zeek_row.get("dwin", 0) or 0)

        # ZEEK_GAP: sjit/djit = jitter (mSec). Not in Zeek conn.log.
        # Requires per-packet timestamps. Default: 0.
        sjit  = float(zeek_row.get("sjit", 0) or 0)
        djit  = float(zeek_row.get("djit", 0) or 0)

        # ZEEK_GAP: tcprtt/synack/ackdat = TCP timing fields. Zeek exposes
        # these in conn.log as conn_state but not as separate timing fields
        # without custom scripts. Default: 0.
        tcprtt = float(zeek_row.get("tcprtt", 0) or 0)
        synack = float(zeek_row.get("synack", 0) or 0)
        ackdat = float(zeek_row.get("ackdat", 0) or 0)

        # ── Suspect artifacts (ZEEK_GAP — TCP ISN; random by design) ─────────
        # ZEEK_GAP: stcpb/dtcpb = TCP base sequence numbers. Available via
        # Zeek with packet capture but are random per RFC 6528. Their presence
        # in UNSW-NB15 baseline is for published-paper parity only.
        stcpb = float(zeek_row.get("stcpb", 0) or 0)
        dtcpb = float(zeek_row.get("dtcpb", 0) or 0)

        # ── ct_* sliding windows ──────────────────────────────────────────────
        # Counts are computed BEFORE appending the current flow to the deque,
        # matching Argus behaviour (the current flow is not counted in its
        # own window).
        #
        # ct_state_ttl key: (state, int(sttl), int(dttl))
        # In the Zeek conn.log path, sttl and dttl default to 0 (ZEEK_GAP).
        # This collapses all flows with the same state into a single bucket
        # keyed as (state, 0, 0), regardless of their actual TTL values.
        # This is the "zero-TTL collapse" — documented in MODULE_NOTES and
        # warned at __init__. To restore per-TTL-bucket semantics, enrich
        # zeek_row with 'sttl'/'dttl' from packet-level capture before calling
        # extract().
        ct_srv_src       = self._count("srv_src",       (src_ip, service))
        ct_state_ttl     = self._count("state_ttl",     (state, int(sttl), int(dttl)))
        ct_dst_ltm       = self._count("dst_ltm",       (dst_ip,))
        ct_src_dport_ltm = self._count("src_dport_ltm", (src_ip, dst_port))
        ct_dst_sport_ltm = self._count("dst_sport_ltm", (dst_ip, src_port))
        ct_dst_src_ltm   = self._count("dst_src_ltm",   (src_ip, dst_ip))
        ct_src_ltm       = self._count("src_ltm",       (src_ip,))
        ct_srv_dst       = self._count("srv_dst",       (dst_ip, service))

        # ct_ftp_cmd: count of FTP commands in this session.
        # ZEEK_GAP: accurate count requires Zeek ftp.log joined on uid.
        # Here we default to 0 unless the caller passes it in (e.g. from a
        # pre-joined enrichment dict).
        ct_ftp_cmd = int(zeek_row.get("ct_ftp_cmd", 0) or 0)

        # ct_flw_http_mthd: count of HTTP methods in this flow.
        # ZEEK_GAP: requires Zeek http.log joined on uid. Default: 0.
        ct_flw_http_mthd = int(zeek_row.get("ct_flw_http_mthd", 0) or 0)

        # ── Append current flow to all relevant deques AFTER counting ─────────
        self._append("srv_src",       (src_ip, service),              1)
        self._append("state_ttl",     (state, int(sttl), int(dttl)), 1)
        self._append("dst_ltm",       (dst_ip,),                      1)
        self._append("src_dport_ltm", (src_ip, dst_port),             1)
        self._append("dst_sport_ltm", (dst_ip, src_port),             1)
        self._append("dst_src_ltm",   (src_ip, dst_ip),               1)
        self._append("src_ltm",       (src_ip,),                      1)
        self._append("srv_dst",       (dst_ip, service),              1)

        # ── Assemble output dict — order matches BASELINE_FEATURES ────────────
        features: dict[str, Any] = {
            # Tier A — conn native
            "dur":               dur,
            "sbytes":            sbytes,
            "dbytes":            dbytes,
            "spkts":             spkts,
            "dpkts":             dpkts,
            "sload":             sload,
            "dload":             dload,
            "smean":             smean,
            "dmean":             dmean,
            # Tier A — categorical
            "proto":             proto,
            "service":           service,
            # Tier B — HTTP log
            "trans_depth":       trans_depth,
            "response_body_len": response_body_len,
            # Tier B — packet level
            "sttl":              sttl,
            "dttl":              dttl,
            "sloss":             sloss,
            "dloss":             dloss,
            "swin":              swin,
            "dwin":              dwin,
            "sjit":              sjit,
            "djit":              djit,
            "sinpkt":            sinpkt,
            "dinpkt":            dinpkt,
            "tcprtt":            tcprtt,
            "synack":            synack,
            "ackdat":            ackdat,
            # Suspect artifacts
            "stcpb":             stcpb,
            "dtcpb":             dtcpb,
            # Argus-specific
            "state":             state,
            # ct_* windows
            "ct_srv_src":        ct_srv_src,
            "ct_state_ttl":      ct_state_ttl,
            "ct_dst_ltm":        ct_dst_ltm,
            "ct_src_dport_ltm":  ct_src_dport_ltm,
            "ct_dst_sport_ltm":  ct_dst_sport_ltm,
            "ct_dst_src_ltm":    ct_dst_src_ltm,
            "ct_ftp_cmd":        ct_ftp_cmd,
            "ct_flw_http_mthd":  ct_flw_http_mthd,
            "ct_src_ltm":        ct_src_ltm,
            "ct_srv_dst":        ct_srv_dst,
        }

        # Safety check — should never fail unless BASELINE_FEATURES changes
        missing = set(BASELINE_FEATURES) - set(features)
        if missing:
            raise RuntimeError(
                f"extract() produced a feature dict missing {sorted(missing)}. "
                "Update FlowFeatureExtractor to match the new BASELINE_FEATURES."
            )

        return features

    def reset(self) -> None:
        """
        Clear all sliding-window deques. Call between test cases or between
        traffic streams that should not share state.
        """
        # _windows[window_name][key] -> deque of fixed-size 1-tokens
        self._windows: dict[str, defaultdict[tuple, deque]] = {
            name: defaultdict(lambda: deque(maxlen=_WINDOW_SIZE))
            for name in (
                "srv_src", "state_ttl", "dst_ltm", "src_dport_ltm",
                "dst_sport_ltm", "dst_src_ltm", "src_ltm", "srv_dst",
            )
        }

    # ─── Internal helpers ─────────────────────────────────────────────────────

    def _validate(self, zeek_row: dict) -> None:
        missing = _REQUIRED_ZEEK_FIELDS - set(zeek_row.keys())
        if missing:
            raise ValueError(
                f"FlowFeatureExtractor.extract(): required Zeek field(s) "
                f"missing from input row: {sorted(missing)}"
            )

    def _count(self, window_name: str, key: tuple) -> int:
        """Return the current length of the deque for (window, key)."""
        return len(self._windows[window_name][key])

    def _append(self, window_name: str, key: tuple, token: int) -> None:
        """Append a token to the deque for (window, key)."""
        self._windows[window_name][key].append(token)


# ─── MODULE_NOTES ─────────────────────────────────────────────────────────────
"""
Phase 2 Limitations — source of truth for the README limitations section.

1. ZERO-FILLED FEATURES (Zeek conn.log has no direct equivalent)
   These features are set to 0.0 by default. Production drift is expected
   because the training distribution is non-zero for most of them.

   Feature           Training dist. note
   ──────────────    ──────────────────────────────────────────────────
   sttl / dttl       Confirmed simulation artifact for Worms class (see
                     train_baseline.py Worms profile). Still informative for
                     other classes but requires packet-level capture to compute.
   sloss / dloss     Retransmit/drop counts. Not in conn.log. Needs weird.log
                     or custom packet-counting Zeek script.
   swin / dwin       TCP window size. Needs conn-extra or packet hook in Zeek.
   sjit / djit       Jitter. Needs per-packet timestamps from Zeek.
   tcprtt            Round-trip time. Not in default Zeek conn.log.
   synack / ackdat   TCP handshake timing. Not in Zeek conn.log without scripts.
   stcpb / dtcpb     TCP ISN (random by design; RFC 6528). Pipeline parity only.
   trans_depth       HTTP pipeline depth — needs http.log join on uid.
   response_body_len HTTP response size — needs http.log join on uid.

2. APPROXIMATED FEATURES (computed differently from Argus)
   Feature           Argus formula vs. this implementation
   ──────────────    ──────────────────────────────────────────────────
   sload / dload     Argus: bits/sec using IP-level byte counts
                     Here: sbytes*8/dur and dbytes*8/dur (application bytes).
                     orig_ip_bytes / resp_ip_bytes available if needed.
   sinpkt / dinpkt   Argus: mean interpacket arrival in ms.
                     Here: dur/pkts in seconds (multiply by 1000 for ms parity).
   state             Argus vocabulary mapped from Zeek conn_state via
                     ZEEK_STATE_MAP. Mapping is approximate — multiple Zeek
                     states collapse to the same Argus token (e.g. RSTO/RSTR
                     both → RST). The OrdinalEncoder trained on Argus vocabulary
                     may produce unknown=-1 for unmapped values.

3. ct_* RECONSTRUCTION ASSUMPTIONS
   - Window size: trailing 100 connections per key (matching Argus default).
   - Window basis: connection-count, NOT time-based. Argus documentation
     says "last 100 connections"; this implementation matches that. If the
     live traffic rate changes dramatically, the time span covered by 100
     connections changes. The training data was generated at fixed lab rates.
   - ct_ftp_cmd: defaulted to 0 unless populated from Zeek ftp.log join.
   - ct_flw_http_mthd: defaulted to 0 unless populated from http.log join.
   - ct_state_ttl ZERO-TTL COLLAPSE: The window key is (state, int(sttl),
     int(dttl)). In the Zeek conn.log-only path, sttl and dttl both default
     to 0 (ZEEK_GAP — no packet-level capture). The effective key therefore
     becomes (state, 0, 0) for every flow, collapsing ALL flows with the same
     mapped Argus state into a single bucket. In training data, different TTL
     values produced distinct buckets. The live ct_state_ttl value will reflect
     "connections with same state AND zero TTL" rather than the training
     semantics of "same state AND same TTL bucket." Distribution shift is
     expected and has been documented as a known limitation. To restore
     per-TTL-bucket semantics, enrich zeek_row with 'sttl'/'dttl' from
     packet-level Zeek scripts before calling extract().
   - No persistence: the deque state is in-process only. If the extractor
     is restarted or horizontally scaled, window state is lost. For L0-full
     inference parity, use a shared Redis/Valkey store or accept degraded
     ct_* accuracy.

4. WINDOW KEY ROUTING (internal use only)
   id.orig_h, id.resp_h, id.orig_p, id.resp_p are required input fields used
   exclusively as deque grouping keys. They are intentionally absent from the
   output feature dict (see config.DROP_ALWAYS). The routing is:
     src_ip   = id.orig_h  -> keys: srv_src, src_dport_ltm, dst_src_ltm, src_ltm
     dst_ip   = id.resp_h  -> keys: dst_ltm, dst_sport_ltm, dst_src_ltm, srv_dst
     src_port = id.orig_p  -> key:  dst_sport_ltm
     dst_port = id.resp_p  -> key:  src_dport_ltm

5. RECOMMENDED ABLATION FOR LIVE DEPLOYMENT
   Based on the baseline experiment results:
   - Start with L3_conn_native (11 features). Macro F1 = 0.65, FPR(Normal) = 20.8%.
   - Add the ct_* reconstruction (L0) to gain +8.4pp macro F1 and -7.6pp FPR,
     at the cost of needing the sliding-window extractor.
   - Do NOT trust Worms F1 as a deployment capability claim — confirmed
     simulation artifact. See train_baseline.py for the full ablation proof.
"""
