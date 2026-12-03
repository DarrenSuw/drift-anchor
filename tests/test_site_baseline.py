"""scripts/site_baseline.py: what goes into a site baseline."""
import importlib.util
from pathlib import Path

import numpy as np
import pytest

from inference.drift import categorical_reference, numeric_reference

_spec_file = importlib.util.spec_from_file_location(
    "site_baseline", Path(__file__).resolve().parents[1] / "scripts" / "site_baseline.py")
sb = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(sb)

SPEC = {"version": "v-test", "categorical": {"proto": ["tcp", "udp"]},
        "reference": {"features": {"dur": numeric_reference(np.linspace(0, 1, 100)),
                                   "proto": categorical_reference(["tcp", "udp"])},
                      "attack_score": {"type": "numeric", "edges": [0.5], "proportions": [0.5, 0.5]}}}


def _row(i, alert=False):
    return {"flow_id": f"lab:{i}", "attack_score": 0.99 if alert else 0.1, "alert": alert,
            "features": {"dur": 9.0 if alert else 0.2, "proto": "udp" if alert else "tcp"}}


def test_alerting_flows_are_left_out_and_provenance_recorded():
    quiet, alerted, dupes = sb.select_baseline_rows([_row(i) for i in range(30)] +
                                                    [_row(100 + i, alert=True) for i in range(5)])
    assert (len(quiet), alerted, dupes) == (30, 5, 0)
    ref = sb.build_site_baseline(quiet, SPEC, ["2026-11-01", "2026-11-02"])
    assert ref["rows"] == 30 and ref["model_version"] == "v-test"
    assert ref["days"] == ["2026-11-01", "2026-11-02"]
    # Only the quiet traffic shaped the baseline: no udp, no long flows.
    assert ref["features"]["proto"]["categories"] == ["tcp"]
    assert ref["attack_score"]["edges"] == [0.5]


def test_a_flow_logged_on_two_days_counts_once():
    """A retried delivery across midnight is in both days' logs."""
    day1, day2 = [_row(1), _row(2)], [_row(2), _row(3)]
    quiet, _, dupes = sb.select_baseline_rows(day1 + day2)
    assert [r["flow_id"] for r in quiet] == ["lab:1", "lab:2", "lab:3"] and dupes == 1


def test_empty_window_is_an_explanation_not_a_traceback():
    quiet, alerted, _ = sb.select_baseline_rows([_row(1, alert=True)])
    assert quiet == [] and alerted == 1
    with pytest.raises(ValueError, match="no baseline rows"):
        sb.build_site_baseline(quiet, SPEC, ["2026-11-01"])


def test_script_does_not_import_the_lambda_module_at_load():
    """aws_lambda.drift builds AWS clients at import; loading the script must
    not, or it fails before --region is read on machines with no default."""
    assert not hasattr(sb, "drift")


def test_independent_exclusion_can_keep_model_alerts():
    rows = [_row(1, alert=True), _row(2, alert=False), _row(3, alert=True)]
    quiet, excluded, dupes = sb.select_baseline_rows(
        rows, exclude_flow_ids={"lab:3"}, filter_model_alerts=False
    )
    assert [r["flow_id"] for r in quiet] == ["lab:1", "lab:2"]
    assert excluded == 1 and dupes == 0
