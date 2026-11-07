"""
Build the committed smoke-test fixture from the held-out test split.

    python scripts/make_smoke_fixture.py

Writes tests/fixtures/smoke_flows.json: a small, fixed sample of raw flow
features (the FLOW_FEATURES_V1 `features` payload), half Normal and half
attacks spread across every attack class, so the deploy job can run
scripts/e2e_check.py without the gitignored dataset.

Expected results are deliberately not stored. The check scores these rows
with the released bundle at run time, so the fixture never goes stale when
the model or its threshold changes.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.config import BASELINE_FEATURES, PROCESSED_DIR  # noqa: E402

OUT = ROOT / "tests" / "fixtures" / "smoke_flows.json"
SEED = 11
PER_ATTACK_CLASS = 4
N_NORMAL = 30


def main() -> None:
    raw = pd.read_parquet(PROCESSED_DIR / "test.parquet")
    labels = pd.read_parquet(PROCESSED_DIR / "y_test.parquet")["class_name"].to_numpy()
    rng = np.random.default_rng(SEED)

    picks: list[int] = []
    for cls in sorted(set(labels) - {"Normal"}):
        pool = np.flatnonzero(labels == cls)
        picks += rng.choice(pool, min(PER_ATTACK_CLASS, len(pool)), replace=False).tolist()
    picks += rng.choice(np.flatnonzero(labels == "Normal"), N_NORMAL, replace=False).tolist()

    rows = raw.iloc[picks][BASELINE_FEATURES]
    flows = [{"label": str(labels[i]),
              "features": {k: (v.item() if hasattr(v, "item") else v) for k, v in rec.items()}}
             for i, rec in zip(picks, rows.to_dict(orient="records"))]

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "source": "UNSW-NB15 held-out test split (data/processed/test.parquet)",
        "seed": SEED,
        "features": BASELINE_FEATURES,
        "flows": flows,
    }, indent=1), encoding="utf-8")
    counts = pd.Series([f["label"] for f in flows]).value_counts().to_dict()
    print(f"wrote {len(flows)} flows to {OUT}: {counts}")


if __name__ == "__main__":
    main()
