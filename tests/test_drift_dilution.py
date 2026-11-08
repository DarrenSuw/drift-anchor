"""scripts/drift_dilution.py: mixing attack traffic into benign days, scored as the drift job does."""
import importlib.util
from pathlib import Path

import numpy as np
import pytest

from inference.drift import categorical_reference, numeric_reference, proportions, psi

_spec_file = importlib.util.spec_from_file_location(
    "drift_dilution", Path(__file__).resolve().parents[1] / "scripts" / "drift_dilution.py")
dd = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(dd)

SCORE_REF = {"type": "numeric", "edges": [0.5], "proportions": [0.9, 0.1]}


def _reference(dur_values, proto_values):
    return {"features": {"dur": numeric_reference(np.asarray(dur_values, dtype=float)),
                         "proto": categorical_reference(proto_values)},
            "attack_score": SCORE_REF}


def _records(durs, protos):
    return [{"dur": d, "proto": p} for d, p in zip(durs, protos)]


def test_bin_index_counts_are_the_drift_jobs_proportions():
    ref = numeric_reference(np.linspace(0, 10, 200))
    values = np.array([-1.0, 0.0, 3.3, 5.0, 9.99, 42.0])
    idx = dd.bin_index(ref, values)
    assert np.allclose(np.bincount(idx, minlength=dd.n_bins(ref)) / len(values), proportions(ref, values))
    cat = categorical_reference(["tcp", "tcp", "udp"])
    vals = ["tcp", "udp", "icmp"]  # icmp falls in the trailing "other" bucket
    idx = dd.bin_index(cat, vals)
    assert np.allclose(np.bincount(idx, minlength=dd.n_bins(cat)) / 3, proportions(cat, vals))


def test_mixture_equals_the_proportions_of_the_concatenated_day():
    """Binned proportions are linear in the mix: the 'exact curve' is the
    drift job's reading of the real concatenated sample."""
    rng = np.random.default_rng(0)
    ref = _reference(rng.normal(0, 1, 500), ["tcp"] * 400 + ["udp"] * 100)
    benign = _records(rng.normal(0, 1, 100), ["tcp"] * 100)
    attack = _records(rng.normal(3, 1, 50), ["udp"] * 50)
    sb, sa = np.zeros(100), np.ones(50)
    pb = dd.pool_proportions(ref, dd.indexed(ref, benign, sb))
    pa = dd.pool_proportions(ref, dd.indexed(ref, attack, sa))
    mixed = dd.mixture(pb, pa, 50 / 150)
    day = benign + attack
    for name in ("dur", "proto"):
        assert np.allclose(mixed[name], proportions(ref["features"][name], [r[name] for r in day]))
    assert np.allclose(mixed["attack_score"], proportions(SCORE_REF, np.concatenate([sb, sa])))
    reading = dd.day_psi(ref, mixed)
    assert reading["max_feature_psi"] == pytest.approx(
        max(psi(ref["features"][n]["proportions"], mixed[n]) for n in ("dur", "proto")))


def _curve(values):
    return [{"attack_share": f, "max_feature_psi": v} for f, v in zip([0.0, 0.01, 0.1, 0.5], values)]


@pytest.mark.parametrize("values, expected", [
    ([0.1, 0.1, 0.2, 0.2], None),     # never fires
    ([0.3, 0.4, 1.0, 2.0], 0.0),      # the benign day alone fires
    ([0.1, 0.2, 0.3, 2.0], 0.1),
    ([0.1, 0.3, 0.2, 2.0], 0.5),      # fires, drops back, fires: the alarm *stays* on from 0.5
])
def test_first_alarm_share(values, expected):
    assert dd.first_alarm_share(_curve(values)) == expected


def test_refined_share_sits_on_the_threshold():
    rng = np.random.default_rng(1)
    ref = _reference(rng.normal(0, 1, 1000), ["tcp"] * 1000)
    pb = dd.pool_proportions(ref, dd.indexed(ref, _records(rng.normal(0, 1, 1000), ["tcp"] * 1000), np.zeros(1000)))
    pa = dd.pool_proportions(ref, dd.indexed(ref, _records(rng.normal(6, 1, 500), ["udp"] * 500), np.ones(500)))
    curve = dd.exact_curve(ref, pb, pa)
    share = dd.refine_alarm_share(ref, pb, pa, curve)
    assert 0 < share <= dd.first_alarm_share(curve)
    at = dd.day_psi(ref, dd.mixture(pb, pa, share))["max_feature_psi"]
    below = dd.day_psi(ref, dd.mixture(pb, pa, share * 0.999))["max_feature_psi"]
    assert below <= dd.PSI_ALARM < at


def test_simulated_days_alarm_on_attack_not_on_the_baseline_itself():
    rng = np.random.default_rng(2)
    durs = rng.normal(0, 1, 2000)
    ref = _reference(durs, ["tcp"] * 2000)
    b_idx = dd.indexed(ref, _records(durs, ["tcp"] * 2000), np.zeros(2000))
    a_idx = dd.indexed(ref, _records(rng.normal(6, 1, 300), ["udp"] * 300), np.ones(300))
    quiet = dd.simulate_days(ref, b_idx, a_idx, 50_000, 0.0, 20, rng)
    loud = dd.simulate_days(ref, b_idx, a_idx, 50_000, 0.3, 20, rng)
    assert quiet["alarm_probability"] == 0.0 and loud["alarm_probability"] == 1.0


def test_comparisons_cover_both_kinds():
    w = {"baseline": [{"x": 1}], "benign": [{"x": 2}]}
    runs = {"r1": {"windows": w, "scan": [{"x": 9}], "http_hosts": ["a"]},
            "r2": {"windows": w, "scan": [{"x": 9}], "http_hosts": ["b"]},
            "r3": {"windows": {"benign": [{"x": 3}]}, "scan": [{"x": 9}], "http_hosts": ["a"]}}
    out = dd.comparisons(runs)
    same = [c for c in out if c["kind"] == "same_workload"]
    diff = [c for c in out if c["kind"] == "different_run"]
    assert len(same) == 4  # r1 and r2, both directions; r3 has one window
    assert len(diff) == 6
    r1_r3 = next(c for c in diff if c["name"] == "r1 -> r3")
    assert r1_r3["same_http_host"] is True and len(r1_r3["reference"]) == 2


def test_http_hosts_reads_the_zeek_host_column(tmp_path):
    log = tmp_path / "http.log"
    log.write_text("#separator \\x09\n#fields\tts\tuid\thost\turi\n"
                   "1\tC1\tsrv:8080\t/\n2\tC2\tsrv:8080\t/x\n3\tC3\tother\t/\n", encoding="utf-8")
    assert dd.http_hosts(log) == ["other", "srv:8080"]
    assert dd.http_hosts(tmp_path / "missing.log") == []


def test_summary_counts_benign_alarms_apart_from_attack_thresholds():
    rows = [{"benign_floor": {"max_feature_psi": 0.4}, "first_alarm_share": 0.0,
             "max_day_flows_one_scan_alarms": None},
            {"benign_floor": {"max_feature_psi": 0.1}, "first_alarm_share": 0.04,
             "max_day_flows_one_scan_alarms": 25_800}]
    s = dd.summarise(rows)
    assert s["benign_day_alone_alarms"] == 1
    assert s["first_alarm_share_range"] == [0.04, 0.04]
    assert s["max_day_flows_one_scan_alarms_range"] == [25_800, 25_800]


def test_an_alarm_that_only_comes_on_above_half_attack_traffic_is_found():
    """Reviewer's case: [0.5, 0.5] baseline and benign day, [0.8, 0.2]
    attack. PSI is ~0.09 at a 50% mix and ~0.42 at pure attack."""
    ref = {"features": {"x": {"type": "categorical", "categories": ["a"], "proportions": [0.5, 0.5]}},
           "attack_score": SCORE_REF}
    benign = {"x": np.array([0.5, 0.5]), "attack_score": np.array([0.9, 0.1])}
    attack = {"x": np.array([0.8, 0.2]), "attack_score": np.array([0.9, 0.1])}
    assert dd.FRACTIONS[-1] == 1.0
    curve = dd.exact_curve(ref, benign, attack)
    share = dd.refine_alarm_share(ref, benign, attack, curve)
    assert share is not None and 0.5 < share < 1.0
    assert dd.day_psi(ref, dd.mixture(benign, attack, share))["max_feature_psi"] > dd.PSI_ALARM


def test_with_request_bytes_shifts_only_http_requests():
    rows = [{"proto": "tcp", "service": "http", "sbytes": 454.0},
            {"proto": "tcp", "service": "-", "sbytes": 44.0},
            {"proto": "udp", "service": "http", "sbytes": 80.0}]
    out = dd.with_request_bytes(rows, 9)
    assert [r["sbytes"] for r in out] == [463.0, 44.0, 80.0]
    assert rows[0]["sbytes"] == 454.0  # input untouched


def test_host_header_control_undoes_a_header_length_change():
    """Same requests, a 9-byte longer Host header: sbytes PSI is large as
    captured and back to ~0 once the header length is matched."""
    def http(sb):
        return {"proto": "tcp", "service": "http", "sbytes": float(sb), "dur": 0.1, "state": "FIN"}
    # 454 sits in its own bin below the 460 edge; +9 bytes carries it across.
    base = [http(s) for s in [454] * 60 + [460] * 40]
    later = [http(s + 9) for s in [454] * 60 + [460] * 40]
    training_ref = {"features": {"sbytes": {"type": "numeric"}, "dur": {"type": "numeric"}},
                    "attack_score": {"edges": [0.5]}}
    runs = {"a": {"http_hosts": ["srv:8080"]}, "b": {"http_hosts": ["srv-479de642:8080"]}}
    c = {"ref_run": "a", "day_run": "b", "reference": base, "day": later}
    out = dd.host_header_control(c, runs, {"proto": [], "service": [], "state": []}, training_ref)
    assert out["host_length_difference_bytes"] == -9
    assert out["sbytes_psi"] > dd.PSI_ALARM
    assert out["sbytes_psi_with_reference_host_length"] == pytest.approx(0.0, abs=1e-9)
    same = {"a": {"http_hosts": ["srv:8080"]}, "b": {"http_hosts": ["srv:8080"]}}
    assert dd.host_header_control(c, same, {}, training_ref) is None
