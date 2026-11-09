"""scripts/cic_false_alarms.py: variants, selection and the ship rule."""
import importlib.util
from pathlib import Path

import numpy as np
import pytest

_spec_file = importlib.util.spec_from_file_location(
    "cic_false_alarms", Path(__file__).resolve().parents[1] / "scripts" / "cic_false_alarms.py")
fa = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(fa)

COLS = ["dur", "proto", "service", "state", "sbytes", "ct_srv_src", "ct_dst_ltm"]


def test_variants_drop_exactly_the_ct_counts():
    v = fa.variants(COLS)
    assert set(v) == {"deployed_config", "support_floor", "no_ct", "no_ct_support_floor"}
    assert v["no_ct"]["drop"] == ("ct_srv_src", "ct_dst_ltm") and v["deployed_config"]["drop"] == ()
    assert v["no_ct_support_floor"]["support_floor"] and not v["no_ct"]["support_floor"]


def test_prepare_drops_columns_and_masks_rare_codes():
    X = np.array([[1.0, 0, 3, 1, 9, 5, 6], [2.0, 1, 4, 1, 8, 5, 6]], dtype=np.float32)
    Z, cols = fa.prepare(X, COLS, ("ct_srv_src", "ct_dst_ltm"), {"service": [3], "ct_srv_src": [5]})
    assert cols == COLS[:5]
    assert Z[:, cols.index("service")].tolist() == [-1.0, 4.0]
    assert X[0, 2] == 3  # the input is not modified
    Z2, cols2 = fa.prepare(X, COLS, (), None)
    assert cols2 == COLS and np.array_equal(Z2, X)


def _result(val_dr, dev_fpr, test_dr=0.77, conf_fpr=0.07):
    return {"unsw": {"val": {"detection_rate": val_dr}, "test": {"detection_rate": test_dr}},
            "cic": {"fpr_ordinary_hosts_development": {"rate": dev_fpr},
                    "fpr_ordinary_hosts_confirmation": {"rate": conf_fpr}}}


def test_selection_never_buys_quiet_hosts_with_lost_detection():
    results = {"deployed_config": _result(0.78, 0.075), "a": _result(0.76, 0.05),
               "b": _result(0.60, 0.001)}       # quietest, but loses 18 points
    assert fa.select(results) == "a"
    assert fa.select({"deployed_config": _result(0.78, 0.075)}) == "deployed_config"


def test_ship_rule_needs_both_criteria():
    control = _result(0.78, 0.075, test_dr=0.77)
    halved = _result(0.77, 0.03, test_dr=0.76, conf_fpr=0.035)
    assert fa.ship_decision(halved, control, 0.071)["ship"]
    not_enough = _result(0.77, 0.03, test_dr=0.76, conf_fpr=0.06)
    d = fa.ship_decision(not_enough, control, 0.071)
    assert not d["ship"] and not d["fpr_criterion_met"] and d["detection_criterion_met"]
    blind = _result(0.77, 0.01, test_dr=0.60, conf_fpr=0.01)
    d = fa.ship_decision(blind, control, 0.071)
    assert not d["ship"] and d["fpr_criterion_met"] and not d["detection_criterion_met"]


def test_shape_box_and_membership():
    cols = ["sbytes", "dbytes"]
    X = np.column_stack([np.arange(100.0), np.arange(100.0) * 2])
    box = fa.shape_box(X, cols, features=cols, q=(10, 90))
    assert box["sbytes"] == pytest.approx((9.9, 89.1))
    m = fa.inside(np.array([[50.0, 100.0], [5.0, 100.0], [50.0, 190.0]]), cols, box)
    assert m.tolist() == [True, False, False]


def test_decode_maps_unknown_and_out_of_range_codes():
    out = fa.decode(np.array([0, 1, -1, 7], dtype=np.float32), ["-", "ssl"])
    assert out.tolist() == ["-", "ssl", "<unknown>", "<unknown>"]


def test_cic_report_splits_development_and_confirmation_hosts():
    data = {"label": np.array(["", "", "", "", "Hulk", ""]),
            "group": np.array(["host a", "host a", "host b", "host b", "victim", "victim"]),
            "day": np.array([fa.DEVELOPMENT_DAY, fa.DEVELOPMENT_DAY, "other", "other", "other", "other"]),
            "service": np.array(["ssl", "dns", "ssl", "dns", "http", "http"], dtype=object)}
    score = np.array([0.9, 0.1, 0.9, 0.1, 0.95, 0.2])
    r = fa.cic_report(score, 0.5, data)
    assert r["fpr_ordinary_hosts_development"]["rate"] == 0.5
    assert r["fpr_ordinary_hosts_confirmation"]["rate"] == 0.5
    assert r["fpr_ordinary_hosts_tls_confirmation"]["rate"] == 1.0
    assert r["fpr_ordinary_hosts_non_tls_confirmation"]["rate"] == 0.0
    assert r["fpr_victims_other_traffic"]["rate"] == 0.0
    assert r["attacks"] == {"Hulk": {"flows": 1, "hits": 1, "rate": 1.0, "rate_95ci": r["attacks"]["Hulk"]["rate_95ci"]}}


def test_unscale_inverts_the_release_scaling():
    from types import SimpleNamespace
    bundle = SimpleNamespace(scaled_columns=["dur", "sbytes"], scaler_center=np.array([1.0, 100.0]),
                             scaler_scale=np.array([2.0, 50.0]))
    X = np.array([[0.0, 0, 0, 0, 1.0, 0, 0], [0.0, 0, 0, 0, -2.0, 0, 0]], dtype=np.float32)
    assert fa.unscale(bundle, X, COLS, features=("sbytes",))["sbytes"].tolist() == [150.0, 0.0]


def test_host_threshold_is_set_on_development_hosts_only():
    n = 200
    data = {"label": np.array([""] * (2 * n) + ["Hulk"] * 10),
            "group": np.array(["host a"] * (2 * n) + ["victim"] * 10),
            "day": np.array([fa.DEVELOPMENT_DAY] * n + ["other"] * n + ["other"] * 10)}
    score = np.concatenate([np.linspace(0, 0.5, n), np.linspace(0, 1.0, n), np.full(10, 0.6)])
    r = fa.at_host_threshold(score, data, fpr=0.01)
    assert 0.49 < r["threshold"] <= 0.5 + 1e-9      # from the development hosts' 0..0.5
    assert r["attack_detection"]["rate"] == 1.0
    assert r["fpr_ordinary_hosts_confirmation"]["rate"] > 0.4  # the noisier later day pays for it
