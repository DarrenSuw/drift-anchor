"""Analyst verdicts -> training rows: labels, skips and what each row means."""
import importlib.util
from pathlib import Path

from src.config import BASELINE_FEATURES
from tests.conftest import raw_features

_spec = importlib.util.spec_from_file_location(
    "export_feedback", Path(__file__).resolve().parents[1] / "scripts" / "export_feedback.py")
ef = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ef)


def _label(verdict, *, sensor="lab-01", features=None, cls="Exploits", aid="a1"):
    return {"alert_id": aid, "flow_id": f"{sensor}:{aid}", "sensor_id": sensor,
            "model_version": "xgb-live-v2.1", "predicted_class": cls, "attack_score": 0.99,
            "ts_ms": 1, "feedback_at_ms": 2, "feedback_verdict": verdict,
            "features": raw_features(0.35) if features is None else features}


def test_verdicts_become_binary_labels_with_the_raw_features():
    rows, skipped = ef.labels_to_rows([_label("true_positive", aid="a1"),
                                       _label("false_positive", aid="a2")])
    assert not skipped
    tp, fp = rows
    assert (tp["is_attack"], tp["attack_type"]) == (1, "Exploits")
    # A false positive was benign traffic, whatever type the model guessed.
    assert (fp["is_attack"], fp["attack_type"]) == (0, "Normal")
    assert all(tp[f] == raw_features(0.35)[f] for f in BASELINE_FEATURES)


def test_skips_are_counted_by_reason():
    labels = [_label(None), _label("true_positive", sensor="e2e-ab12"),
              _label("true_positive", features="gone"),
              _label("true_positive", features={"dur": 1.0})]
    rows, skipped = ef.labels_to_rows(labels)
    assert rows == []
    assert skipped == {"no verdict": 1, "synthetic sensor": 1,
                       "no features (labelled before alerts carried them)": 1,
                       "incomplete features": 1}


def test_synthetic_labels_kept_on_request():
    rows, _ = ef.labels_to_rows([_label("true_positive", sensor="e2e-ab12")], include_synthetic=True)
    assert len(rows) == 1


def test_summary_reports_observed_precision_per_release():
    rows, _ = ef.labels_to_rows([_label("true_positive", aid="a1"), _label("true_positive", aid="a2"),
                                 _label("false_positive", aid="a3")])
    assert ef.summarise(rows) == ["  xgb-live-v2.1: 3 reviewed, 2 true positive, 1 false positive, "
                                  "observed precision 0.667"]
