"""scripts/site_baseline.py: what goes into a site baseline."""
import importlib.util
from pathlib import Path

import numpy as np

from inference.drift import categorical_reference, numeric_reference

_spec_file = importlib.util.spec_from_file_location(
    "site_baseline", Path(__file__).resolve().parents[1] / "scripts" / "site_baseline.py")
sb = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(sb)

SPEC = {"version": "v-test", "categorical": {"proto": ["tcp", "udp"]},
        "reference": {"features": {"dur": numeric_reference(np.linspace(0, 1, 100)),
                                   "proto": categorical_reference(["tcp", "udp"])},
                      "attack_score": {"type": "numeric", "edges": [0.5], "proportions": [0.5, 0.5]}}}


def test_alerting_flows_are_left_out_and_provenance_recorded():
    rows = [{"attack_score": 0.1, "alert": False, "features": {"dur": 0.2, "proto": "tcp"}}] * 30 + \
           [{"attack_score": 0.99, "alert": True, "features": {"dur": 9.0, "proto": "udp"}}] * 5
    ref, alerted = sb.build_site_baseline(rows, SPEC, ["2026-11-01", "2026-11-02"])
    assert alerted == 5 and ref["rows"] == 30
    assert ref["model_version"] == "v-test" and ref["days"] == ["2026-11-01", "2026-11-02"]
    # Only the quiet traffic shaped the baseline: no udp, no long flows.
    assert ref["features"]["proto"]["categories"] == ["tcp"]
    assert ref["features"]["proto"]["type"] == "categorical"
    assert ref["attack_score"]["edges"] == [0.5]
