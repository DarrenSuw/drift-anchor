"""
drift_anchor/src/config.py
Single source of truth for all paths, constants, and feature definitions.
"""

from pathlib import Path

# ─── Project Root ────────────────────────────────────────────────────────────
ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
PROCESSED_DIR = DATA_DIR / "processed"
MODELS_DIR = ROOT_DIR / "models"
RESULTS_DIR = ROOT_DIR / "results"
NOTEBOOKS_DIR = ROOT_DIR / "notebooks"

# ─── Raw Data Files ──────────────────────────────────────────────────────────
TRAIN_CSV = DATA_DIR / "UNSW_NB15_training-set.csv"
TEST_CSV = DATA_DIR / "UNSW_NB15_testing-set.csv"
FEATURES_CSV = DATA_DIR / "NUSW-NB15_features.csv"

# ─── Processed Outputs ───────────────────────────────────────────────────────
TRAIN_PROCESSED = PROCESSED_DIR / "train_processed.parquet"
TEST_PROCESSED = PROCESSED_DIR / "test_processed.parquet"
ENCODER_PATH = MODELS_DIR / "encoder_v1.pkl"
CAT_ENCODER_PATH = MODELS_DIR / "cat_encoder_v1.pkl"
STATE_ENCODER_PATH = MODELS_DIR / "state_encoder_v1.pkl"
SCALER_PATH = MODELS_DIR / "scaler_v1.pkl"
BASELINE_MODEL_PATH = MODELS_DIR / "xgboost_baseline_v1.pkl"
METRICS_PATH = RESULTS_DIR / "metrics_baseline_v1.json"

# ─── Reproducibility ─────────────────────────────────────────────────────────
RANDOM_SEED = 42

# ─── Label Definitions ───────────────────────────────────────────────────────
# attack_cat values in the dataset (string labels).
#
# ORDER IS A CONTRACT: list index == model output index. The model is trained
# on sklearn LabelEncoder codes, and LabelEncoder sorts classes
# alphabetically, so this list MUST stay sorted. The scorer decodes
# predict() output with this list (unless the model artifact carries its own
# class_names attribute). A previous unsorted order mapped the model's Normal
# output (index 6) to "Generic".
ATTACK_CATEGORIES = [
    "Analysis",
    "Backdoor",
    "DoS",
    "Exploits",
    "Fuzzers",
    "Generic",
    "Normal",
    "Reconnaissance",
    "Shellcode",
    "Worms",
]
assert ATTACK_CATEGORIES == sorted(ATTACK_CATEGORIES), (
    "ATTACK_CATEGORIES must be in LabelEncoder (sorted) order"
)
NUM_CLASSES = len(ATTACK_CATEGORIES)  # 10 (Normal + 9 attack types)

# ─── Feature Buckets (Reproducibility Tier System) ──────────────────────────
# Features are grouped by how faithfully they can be reproduced at inference
# time from a live Zeek pipeline. Each tier is a HYPOTHESIS to be verified
# against Zeek documentation in Phase 2 before the live pipeline is wired up.
# Failing to verify these tiers risks training-serving skew.

# Dropped before anything else — identifiers or raw timestamps with no
# predictive meaning for live traffic (2015 timestamps are meaningless in 2026)
DROP_ALWAYS = [
    "srcip",    # IP identifier — not a flow behavior signal
    "sport",    # port number alone is not reliable signal
    "dstip",    # IP identifier
    "dsport",   # port number alone
    "Stime",    # raw Unix timestamp — dataset artifact
    "Ltime",    # raw Unix timestamp — dataset artifact
    "id",       # row index, not a feature
]

# Features whose provenance is unclear or that need deeper investigation before
# being assigned to a tier. Kept OUT of BASELINE_FEATURES deliberately:
#   - 'rate'            : packets/sec — formula may differ across tools
#   - 'is_ftp_login'    : binary flag — unclear if Zeek ftp.log exposes this exactly
#   - 'is_sm_ips_ports' : same-IP/port heuristic — requires custom Zeek script
NEEDS_REVIEW_FEATURES = ["rate", "is_ftp_login", "is_sm_ips_ports"]

# ── Tier A — Conn-native (HYPOTHESIS: directly derivable from Zeek conn.log) ──
# Duration, byte counts, and packet counts are first-class fields in conn.log.
# Load (bits/sec) and mean size are straightforward derivatives.
TIER_A_CONN_NATIVE = [
    "dur",      # connection duration
    "sbytes",   # source→dest bytes
    "dbytes",   # dest→source bytes
    "spkts",    # source→dest packet count
    "dpkts",    # dest→source packet count
    "sload",    # source bits/sec
    "dload",    # dest bits/sec
    "smean",    # mean source packet size
    "dmean",    # mean dest packet size
]

# ── Tier A — Categorical (HYPOTHESIS: proto from conn.log; service from service field) ──
# The '-' value in 'service' is meaningful (unidentified service) — do NOT treat as NaN.
TIER_A_CATEGORICAL = [
    "proto",    # TCP/UDP/ICMP etc.
    "service",  # http, ftp, ssh, dns, '-' (unidentified)
]

# ── Tier B — HTTP log (HYPOTHESIS: derivable from Zeek http.log per flow) ──
# Requires joining conn.log with http.log on uid. Feasible but adds pipeline complexity.
TIER_B_HTTP_LOG = [
    "trans_depth",       # HTTP pipeline depth
    "response_body_len", # HTTP response body size
]

# ── Tier B — Packet-level (HYPOTHESIS: available via Zeek, verify field names) ──
# TTL, window size, jitter, and timing features — high importance in published
# papers. FLAG: sttl/dttl are sometimes dataset artifacts in UNSW-NB15;
# verify against Zeek conn.log field availability in Phase 2.
TIER_B_PACKET_LEVEL = [
    "sttl",     # source TTL     [FLAG: verify not a dataset artifact]
    "dttl",     # dest TTL       [FLAG: verify not a dataset artifact]
    "sloss",    # source packets retransmitted/dropped
    "dloss",    # dest packets retransmitted/dropped
    "swin",     # source TCP window size
    "dwin",     # dest TCP window size
    "sjit",     # source jitter (mSec)
    "djit",     # dest jitter (mSec)
    "sinpkt",   # source interpacket arrival (mSec)
    "dinpkt",   # dest interpacket arrival (mSec)
    "tcprtt",   # TCP round-trip time
    "synack",   # SYN→ACK time
    "ackdat",   # ACK→data time
]

# ── Suspect artifact — TCP initial sequence numbers ───────────────────────────
# stcpb/dtcpb are random by design (RFC 6528). Including them risks the model
# memorising dataset-specific ISN distributions rather than learning behaviour.
# Included in L0 baseline to measure impact; ablated from L2 onward.
SUSPECT_ARTIFACT = [
    "stcpb",    # source TCP base sequence number — random, likely not predictive
    "dtcpb",    # dest TCP base sequence number   — random, likely not predictive
]

# ── Argus-specific categorical — connection state vocabulary ──────────────────
# 'state' uses Argus vocabulary (FIN, CON, REQ, RST, …) which does NOT map
# 1-to-1 to Zeek conn_state. Included for baseline parity with published papers;
# a translation layer will be required before live inference.
ARGUS_SPECIFIC = [
    "state",    # Argus connection state — NOT the same as Zeek conn_state
]

# ── ct_* features — Argus sliding-window aggregations ────────────────────────
# Computed over the last 100 connections per key. These dominate feature
# importance in published UNSW-NB15 papers but CANNOT be reproduced from Zeek
# conn.log without reimplementing the exact same windowing logic.
# Included in L0 baseline for published-comparable numbers; ablated at L1.
CT_FEATURES = [
    "ct_srv_src",       # connections to same service from same src (last 100)
    "ct_state_ttl",     # connections per state/TTL combo (last 100)
    "ct_dst_ltm",       # connections to same dst (last 100, by time)
    "ct_src_dport_ltm", # connections from same src to same dport (last 100)
    "ct_dst_sport_ltm", # connections to same dst from same sport (last 100)
    "ct_dst_src_ltm",   # connections between same src/dst pair (last 100)
    "ct_ftp_cmd",       # FTP commands in session
    "ct_flw_http_mthd", # HTTP methods in flow
    "ct_src_ltm",       # connections from same src (last 100, by time)
    "ct_srv_dst",       # connections to same service at same dst (last 100)
]

# ── Convenience aliases (kept for backward compat with data_audit.py) ─────────
CATEGORICAL_FEATURES = TIER_A_CATEGORICAL + ARGUS_SPECIFIC

# ─── BASELINE_FEATURES — union of all tiers ──────────────────────────────────
# This is what the first model trains on. Every tier is represented so results
# are comparable to published UNSW-NB15 papers.
BASELINE_FEATURES = (
    TIER_A_CONN_NATIVE
    + TIER_A_CATEGORICAL
    + TIER_B_HTTP_LOG
    + TIER_B_PACKET_LEVEL
    + SUSPECT_ARTIFACT
    + ARGUS_SPECIFIC
    + CT_FEATURES
)

# ─── ABLATION_LADDER ─────────────────────────────────────────────────────────
# Ordered dict of named feature sets for systematic ablation experiments.
# Each level removes one class of suspect features so we can measure its
# marginal contribution and assess live-inference feasibility.
ABLATION_LADDER: dict[str, list[str]] = {
    # L0: full feature set — replicates published paper conditions
    "L0_full": list(BASELINE_FEATURES),

    # L1: remove Argus ct_* windowed aggregations
    #     → quantifies how much of the signal comes from features we cannot
    #       reproduce from Zeek without reimplementing Argus windowing.
    "L1_no_ct": [
        f for f in BASELINE_FEATURES if f not in CT_FEATURES
    ],

    # L2: additionally remove TTL fields and TCP ISN artifacts
    #     → tests whether the model can still generalise without features
    #       that may be dataset-specific or randomly distributed.
    "L2_no_ct_no_artifacts": [
        f for f in BASELINE_FEATURES
        if f not in CT_FEATURES
        and f not in ("sttl", "dttl") + tuple(SUSPECT_ARTIFACT)
    ],

    # L3: conn-native only — the minimum reproducible feature set
    #     → this is the target for the live Zeek pipeline; if L3 performance
    #       is acceptable, the pipeline needs no custom Argus reimplementation.
    "L3_conn_native": TIER_A_CONN_NATIVE + TIER_A_CATEGORICAL,

    # L4: L0 minus the five features identified as Worms simulation artifacts.
    #     Empirical finding from Worms feature profile (train_baseline.py):
    #       - sttl      : constant (single value) across all 24 Worms test rows
    #       - dttl      : only 2 distinct values in Worms test rows
    #       - ct_dst_sport_ltm : constant 0.0 across all Worms test rows
    #       - service   : only 2 distinct values in Worms test rows
    #       - state     : only 2 distinct values in Worms test rows
    #     If Worms F1 collapses at L4 vs L0, this confirms those features are
    #     a simulation fingerprint, not generalizable attack behaviour.
    #     Note: sttl is hereby reclassified from TIER_B_PACKET_LEVEL "flagged"
    #     to confirmed simulation artifact for the Worms class.
    "L4_no_worms_giveaways": [
        f for f in BASELINE_FEATURES
        if f not in {"sttl", "dttl", "ct_dst_sport_ltm", "service", "state"}
    ],

    # L5: L4 minus ct_state_ttl.
    #     After L4 training, ct_state_ttl jumped to #1 feature importance (gain=145)
    #     and compensated for the removed raw TTL/state features — the model found
    #     the same simulation fingerprint through the aggregated ct_* proxy.
    #     L5 tests whether removing this last TTL-proxy finally collapses Worms F1.
    #     If Worms F1 remains high even in L5, some other feature(s) carry the
    #     Worms fingerprint and a full scan of all remaining features for
    #     low-cardinality Worms distributions is required.
    "L5_no_ttl_proxies": [
        f for f in BASELINE_FEATURES
        if f not in {"sttl", "dttl", "ct_dst_sport_ltm", "service", "state", "ct_state_ttl"}
    ],
}

# ── L6_live — what the Zeek sensor can actually reproduce ─────────────────────
# Verified against the raw CSVs: sload/dload = (bytes - mean)*8/dur,
# sinpkt/dinpkt = dur*1000/(pkts-1), ct_* = matches among the last 100 flows
# globally (current flow included; min 1, max < 100), state is a function of
# proto, direction and TCP outcome. Everything else is zero-filled at the
# sensor (TTL, window, jitter, RTT, loss, ISN, http/ftp joins, ct_state_ttl),
# so a model that uses it scores different inputs live than it was trained on.
LIVE_FEATURES = (
    TIER_A_CONN_NATIVE
    + ["sinpkt", "dinpkt"]
    + TIER_A_CATEGORICAL
    + ["state"]
    + ["ct_srv_src", "ct_dst_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm",
       "ct_dst_src_ltm", "ct_src_ltm", "ct_srv_dst"]
)
ABLATION_LADDER["L6_live"] = list(LIVE_FEATURES)

# Only these levels may be deployed behind the Zeek sensor.
SERVABLE_LEVELS = ("L3_conn_native", "L6_live")

# Target column
TARGET_COL = "attack_cat"
BINARY_TARGET_COL = "label"  # 0=Normal, 1=Attack (available but not primary)


# ─── Config Validator ─────────────────────────────────────────────────────────
def validate_config(columns: list[str]) -> None:
    """
    Raise a ValueError if any feature in BASELINE_FEATURES is absent from
    `columns` (i.e. the column list of a loaded DataFrame).

    Call this immediately after pd.read_csv() to catch schema drift early
    rather than getting a cryptic KeyError inside a preprocessing step.

    Parameters
    ----------
    columns : list[str]
        Column names from the loaded DataFrame (e.g. list(df.columns)).

    Raises
    ------
    ValueError
        Lists every missing feature so all problems surface in one shot.
    """
    missing = sorted(set(BASELINE_FEATURES) - set(columns))
    if missing:
        missing_str = "\n  ".join(missing)
        raise ValueError(
            f"validate_config: {len(missing)} feature(s) in BASELINE_FEATURES "
            f"are absent from the provided column list:\n  {missing_str}\n"
            "Fix: check for column-name renames between raw and partition CSVs, "
            "or update BASELINE_FEATURES in config.py."
        )
