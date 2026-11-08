"""Site baseline: drift measured against a deployment's own traffic."""
import numpy as np

from inference.drift import feature_psi, proportions, psi, site_reference

EDGES = [round(0.05 * i, 2) for i in range(1, 20)]


def _flows(rng, n, *, state="FIN", spkts=10.0):
    return [{"state": state, "spkts": float(rng.poisson(spkts) + 1), "dur": float(rng.exponential(0.5))}
            for _ in range(n)]


def _max_psi(ref, rows):
    return max(feature_psi(ref, {k: [r[k] for r in rows] for k in ref["features"]}).values())


def test_reference_has_the_bundle_shape_and_skips_unset_features():
    rng = np.random.default_rng(0)
    rows = _flows(rng, 300)
    rows[0]["dur"] = None  # a feature not set on every flow cannot be binned
    ref = site_reference(rows, [0.01] * 300, {"state"}, ["state", "spkts", "dur"], EDGES)
    assert set(ref["features"]) == {"state", "spkts"}
    assert ref["features"]["state"]["type"] == "categorical"
    assert ref["features"]["spkts"]["type"] == "numeric"
    # The score keeps the training reference's fixed edges, so it stays comparable.
    assert ref["attack_score"]["edges"] == EDGES
    assert ref["source"] == "site baseline (300 flows)"


def test_same_site_traffic_is_stable_and_a_shift_is_not():
    rng = np.random.default_rng(1)
    ref = site_reference(_flows(rng, 2000), [0.01] * 2000, {"state"}, ["state", "spkts", "dur"], EDGES)
    assert _max_psi(ref, _flows(rng, 2000)) < 0.1
    scan = _flows(rng, 2000, state="RST", spkts=0.0)
    assert _max_psi(ref, scan) > 0.25


def test_score_psi_uses_fixed_edges():
    ref = site_reference(_flows(np.random.default_rng(2), 100), [0.01] * 100, {"state"}, ["state"], EDGES)
    shifted = proportions(ref["attack_score"], [0.97] * 100)
    assert psi(ref["attack_score"]["proportions"], shifted) > 1.0
