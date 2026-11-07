"""
src/ingestion/feature_extractor.py

Stateful feature extraction from Zeek conn.log flows into the UNSW-NB15
(Argus) feature schema. Output keys match config.BASELINE_FEATURES.

Every formula below was checked against the raw UNSW-NB15 CSVs, not taken
from documentation:

  sbytes/dbytes  IP-level bytes (TCP SYN-only flows are >= 40 bytes), so
                 Zeek orig_ip_bytes/resp_ip_bytes, not payload bytes
  smean/dmean    bytes / pkts                                 (exact)
  sload/dload    (bytes - mean) * 8 / dur                     (median ratio 1.000)
  sinpkt/dinpkt  dur * 1000 / (pkts - 1), milliseconds        (median ratio 1.000)
  ct_*           flows matching the key among the last 100 flows seen,
                 current flow included (min 1, max < 100 in the data)
  state          function of proto, direction and TCP outcome (crosstab of
                 state x proto x has-reply in the data)

Features with no conn.log equivalent are zero-filled and listed in
ZEEK_GAP_FEATURES. Models served behind this sensor must not use them
(config.LIVE_FEATURES / the L6_live level).
"""
from __future__ import annotations

import sys
from collections import Counter, deque
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from src.config import BASELINE_FEATURES  # noqa: E402

_WINDOW_SIZE = 100

# Zero-filled: not derivable from conn.log (see config.LIVE_FEATURES).
ZEEK_GAP_FEATURES = (
    "trans_depth", "response_body_len", "sttl", "dttl", "sloss", "dloss",
    "swin", "dwin", "sjit", "djit", "tcprtt", "synack", "ackdat",
    "stcpb", "dtcpb", "ct_state_ttl", "ct_ftp_cmd", "ct_flw_http_mthd",
)

# ct_* window keys: feature -> fields of the flow that must match.
_CT_KEYS: dict[str, tuple[str, ...]] = {
    "ct_srv_src":       ("src_ip", "service"),
    "ct_dst_ltm":       ("dst_ip",),
    "ct_src_dport_ltm": ("src_ip", "dst_port"),
    "ct_dst_sport_ltm": ("dst_ip", "src_port"),
    "ct_dst_src_ltm":   ("src_ip", "dst_ip"),
    "ct_src_ltm":       ("src_ip",),
    "ct_srv_dst":       ("dst_ip", "service"),
}

# TCP: Zeek conn_state -> Argus state. In the data, TCP flows with a reply
# are FIN (closed) / CON (open) / RST; without a reply they are REQ.
ZEEK_TCP_STATE_MAP: dict[str, str] = {
    "SF": "FIN", "S2": "FIN", "S3": "FIN",
    "S1": "CON", "OTH": "CON",
    "S0": "REQ", "SH": "REQ",
    "REJ": "RST", "RSTO": "RST", "RSTR": "RST", "RSTOS0": "RST",
    "RSTRH": "RST", "SHR": "RST", "SHSR": "RST",
}

_REQUIRED_ZEEK_FIELDS = {
    "id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p",
    "proto", "service", "conn_state",
}


def _num(row: dict, *keys: str) -> float:
    """First present, non-empty numeric field among keys (Zeek '-' = absent)."""
    for k in keys:
        v = row.get(k)
        if v not in (None, "", "-"):
            return float(v)
    return 0.0


def argus_state(proto: str, conn_state: str, resp_pkts: float) -> str:
    if proto == "tcp":
        return ZEEK_TCP_STATE_MAP.get(conn_state, "CON" if resp_pkts > 0 else "REQ")
    # Non-TCP in the data: CON with a reply, INT without (all protocols).
    return "CON" if resp_pkts > 0 else "INT"


def _rate(nbytes: float, mean: float, dur: float) -> float:
    return (nbytes - mean) * 8.0 / dur if dur > 0 else 0.0


def _inter_packet_ms(dur: float, pkts: float) -> float:
    return dur * 1000.0 / (pkts - 1) if pkts > 1 else 0.0


class FlowFeatureExtractor:
    """
    Converts Zeek conn.log rows into UNSW-NB15-schema feature dicts.

    ct_* state is one global window of the last 100 flows (O(1) per flow,
    bounded memory). Feed flows in time order from one sensor; not
    thread-safe — use one instance per stream.
    """

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self._window: deque[dict[str, tuple]] = deque()
        self._counts: dict[str, Counter] = {name: Counter() for name in _CT_KEYS}

    def extract(self, zeek_row: dict[str, Any]) -> dict[str, Any]:
        missing = _REQUIRED_ZEEK_FIELDS - set(zeek_row)
        if missing:
            raise ValueError(
                f"FlowFeatureExtractor.extract(): required Zeek field(s) "
                f"missing from input row: {sorted(missing)}"
            )

        proto = str(zeek_row["proto"]).lower()
        service = str(zeek_row["service"] or "-")
        key_fields = {
            "src_ip": zeek_row["id.orig_h"],
            "dst_ip": zeek_row["id.resp_h"],
            "src_port": str(zeek_row["id.orig_p"]),
            "dst_port": str(zeek_row["id.resp_p"]),
            "service": service,
        }

        dur = _num(zeek_row, "duration")
        spkts = _num(zeek_row, "orig_pkts")
        dpkts = _num(zeek_row, "resp_pkts")
        sbytes = _num(zeek_row, "orig_ip_bytes", "orig_bytes")
        dbytes = _num(zeek_row, "resp_ip_bytes", "resp_bytes")
        smean = sbytes / spkts if spkts > 0 else 0.0
        dmean = dbytes / dpkts if dpkts > 0 else 0.0

        features: dict[str, Any] = {name: 0.0 for name in ZEEK_GAP_FEATURES}
        features.update({
            "dur": dur,
            "sbytes": sbytes,
            "dbytes": dbytes,
            "spkts": spkts,
            "dpkts": dpkts,
            "sload": _rate(sbytes, smean, dur),
            "dload": _rate(dbytes, dmean, dur),
            "smean": smean,
            "dmean": dmean,
            "sinpkt": _inter_packet_ms(dur, spkts),
            "dinpkt": _inter_packet_ms(dur, dpkts),
            "proto": proto,
            "service": service,
            "state": argus_state(proto, str(zeek_row["conn_state"]), dpkts),
        })
        features.update(self._observe(key_fields))

        return {name: features[name] for name in BASELINE_FEATURES}

    def _observe(self, fields: dict[str, str]) -> dict[str, int]:
        keys = {name: tuple(fields[f] for f in spec) for name, spec in _CT_KEYS.items()}
        self._window.append(keys)
        for name, key in keys.items():
            self._counts[name][key] += 1
        if len(self._window) > _WINDOW_SIZE:
            evicted = self._window.popleft()
            for name, key in evicted.items():
                counter = self._counts[name]
                counter[key] -= 1
                if counter[key] == 0:
                    del counter[key]
        return {name: self._counts[name][key] for name, key in keys.items()}
