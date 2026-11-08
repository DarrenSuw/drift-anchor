"""Analyst verdicts -> training rows: labels, skips and what each row means."""
import importlib.util
from pathlib import Path

from src.config import BASELINE_FEATURES
from tests.conftest import raw_features

_spec = importlib.util.spec_from_file_location(
    "export_feedback", Path(__file__).resolve().parents[1] / "scripts" / "export_feedback.py")
ef = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ef)


def _label(verdict, *, sensor="lab-01", features=None, cls="Exploits", aid="a1", at=2):
    return {"alert_id": aid, "flow_id": f"{sensor}:{aid}", "sensor_id": sensor,
            "model_version": "xgb-live-v2.1", "predicted_class": cls, "attack_score": 0.99,
            "ts_ms": 1, "feedback_at_ms": at, "feedback_verdict": verdict,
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
    labels = [_label(None, aid="a1"), _label("true_positive", sensor="e2e-ab12", aid="a2"),
              _label("true_positive", features="gone", aid="a3"),
              _label("true_positive", features={"dur": 1.0}, aid="a4")]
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


def test_newest_verdict_per_alert_wins_whatever_the_listing_order():
    newer, older = _label("false_positive", at=20), _label("true_positive", at=10)
    for labels in ([older, newer], [newer, older]):
        rows, skipped = ef.labels_to_rows(labels)
        assert [r["verdict"] for r in rows] == ["false_positive"]
        assert skipped == {"superseded by a newer verdict on the same alert": 1}


def test_empty_export_still_rewrites_the_output(tmp_path, monkeypatch):
    """A stale table from another release must not survive an export that
    found nothing to write."""
    import pandas as pd
    out = tmp_path / "labels.parquet"
    pd.DataFrame([{"stale": 1}]).to_parquet(out)
    monkeypatch.setattr(ef, "tf_output", lambda name: "data-bucket")
    monkeypatch.setattr(ef, "read_labels", lambda *a: [])
    monkeypatch.setattr("sys.argv", ["export_feedback.py", "--out", str(out)])
    assert ef.main() == 0
    table = pd.read_parquet(out)
    assert len(table) == 0 and list(table.columns) == ef.COLUMNS



def test_detector_alerts_are_labelled_and_summarised_apart():
    scan = _label("true_positive", aid="s1", cls="Reconnaissance")
    scan["detector"] = "trw_scan"
    rows, _ = ef.labels_to_rows([_label("true_positive", aid="m1"), scan])
    assert {r["detector"] for r in rows} == {"model", "trw_scan"}
    assert ef.summarise(rows) == [
        "  xgb-live-v2.1: 1 reviewed, 1 true positive, 0 false positive, observed precision 1.000",
        "  xgb-live-v2.1 (trw_scan): 1 reviewed, 1 true positive, 0 false positive, observed precision 1.000",
    ]
