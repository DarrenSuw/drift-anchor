"""Leave-one-attack-out study: fold mechanics on synthetic data (no dataset needed)."""
import numpy as np
import pytest

from src import leave_one_out as loo
from src.config import ATTACK_CATEGORIES, NUM_CLASSES
from src.train_select import NORMAL

DOS = ATTACK_CATEGORIES.index("DoS")
WORMS = ATTACK_CATEGORIES.index("Worms")


def test_wilson_interval_bounds_and_edges():
    assert loo.wilson_interval(0, 0) is None
    lo, hi = loo.wilson_interval(0, 24)
    assert lo == pytest.approx(0.0, abs=1e-12) and 0.1 < hi < 0.2  # zero hits still leaves real uncertainty at n=24
    lo, hi = loo.wilson_interval(24, 24)
    assert hi == pytest.approx(1.0, abs=1e-12) and 0.8 < lo < 0.9
    lo, hi = loo.wilson_interval(50, 100)
    assert lo < 0.5 < hi and hi - lo == pytest.approx(0.192, abs=0.002)


def test_without_class_drops_rows_and_their_weights():
    X = np.arange(12, dtype=np.float32).reshape(6, 2)
    y = np.array([NORMAL, DOS, DOS, WORMS, NORMAL, DOS])
    w = np.arange(6, dtype=float)
    Xa, ya, wa = loo.without_class(X, y, w, DOS)
    assert DOS not in ya and len(Xa) == len(ya) == len(wa) == 3
    assert wa.tolist() == [0.0, 3.0, 4.0]
    assert loo.without_class(X, y, w, None)[1] is y


def test_exact_overlap_counts_rows_by_training_label():
    X_train = np.array([[1, 1], [2, 2], [3, 3]], dtype=np.float32)
    y_train = np.array([NORMAL, DOS, DOS])
    X_query = np.array([[1, 1], [2, 2], [2, 2], [9, 9]], dtype=np.float32)
    ov = loo.exact_overlap(X_train, y_train, X_query)
    assert ov["rows"] == 4
    assert ov["in_training_as_attack"] == 2 and ov["in_training_as_normal"] == 1
    assert ov["share_in_training_as_attack"] == 0.5


def _synthetic(n_per_class: int, rng):
    """Normal near 0, each attack family offset in its own direction."""
    X, y = [], []
    for c in range(NUM_CLASSES):
        centre = np.zeros(NUM_CLASSES, dtype=np.float32)
        if c != NORMAL:
            centre[c] = 4.0
        X.append(rng.normal(centre, 1.0, size=(n_per_class, NUM_CLASSES)))
        y.append(np.full(n_per_class, c))
    return np.vstack(X).astype(np.float32), np.concatenate(y)


def test_a_held_out_family_is_never_a_training_target(monkeypatch):
    """Native API trains with a gap in the labels; the output keeps all ten
    columns in contract order, and the held-out family is reported apart."""
    monkeypatch.setattr(loo, "NUM_ROUNDS", 30)
    rng = np.random.default_rng(0)
    Xtr, ytr = _synthetic(60, rng)
    Xva, yva = _synthetic(30, rng)
    Xte, yte = _synthetic(30, rng)
    Xa, ya, wa = loo.without_class(Xtr, ytr, np.ones(len(ytr)), DOS)
    Xv, yv, _ = loo.without_class(Xva, yva, None, DOS)
    booster = loo.fit(Xa, ya, wa, Xv, yv)
    proba = loo.predict(booster, Xte)
    assert proba.shape == (len(Xte), NUM_CLASSES)
    # A family the model never saw gets less probability of its own than
    # one it trained on does.
    assert proba[yte == DOS, DOS].mean() < proba[yte == WORMS, WORMS].mean() / 2

    from src.train_select import attack_score, threshold_for_fpr
    t = threshold_for_fpr(attack_score(loo.predict(booster, Xv))[yv == NORMAL], 0.01)
    fold = loo.evaluate_fold(proba, yte, t, DOS)
    held = fold["held_out"]
    assert held["rows"] == 30 and 0.0 <= held["rate"] <= 1.0
    assert "DoS" not in held["alerts_attributed_to"]  # attributed only to seen families
    assert fold["seen_families_detection"]["rows"] == 30 * 8
    # Synthetic DoS lies along a direction no other class uses, so a model
    # that never saw it ranks it against benign at about chance: the failure
    # the study exists to measure.
    assert 0.3 < held["auroc_vs_benign"] < 0.7


def test_reference_fold_has_no_held_out_section():
    rng = np.random.default_rng(1)
    _, y = _synthetic(10, rng)
    proba = np.full((len(y), NUM_CLASSES), 1.0 / NUM_CLASSES)
    fold = loo.evaluate_fold(proba, y, 0.5, None)
    assert "held_out" not in fold
    assert fold["seen_families_detection"]["rows"] == 10 * 9


def _fold(per_family: dict[str, tuple[int, int]], held: str | None, seen_rate: float = 0.5) -> dict:
    fold = {
        "test_benign_fpr": 0.01,
        "seen_families_detection": {"rate": seen_rate},
        "per_family_detection": {f: {"detected": d, "rows": n, "rate": d / n} for f, (d, n) in per_family.items()},
    }
    if held:
        d, n = per_family[held]
        fold["held_out"] = {"detected": d, "rows": n, "rate": d / n, "rate_95ci": loo.wilson_interval(d, n),
                            "auroc_vs_benign": 0.9, "alerts_attributed_to": {"Exploits": d},
                            "exact_overlap_with_training": {"share_in_training_as_attack": 0.0}}
    return fold


def test_summary_compares_with_the_reference_on_the_same_rows():
    """Holding out a hard family must not look like the other families got
    easier: the reference is scored on the fold's seen families only."""
    reference = {"Fuzzers": (10, 100), "DoS": (90, 100)}
    folds = {
        "none (reference)": _fold(reference, None),
        "Fuzzers": _fold({"Fuzzers": (2, 100), "DoS": (92, 100)}, "Fuzzers", seen_rate=0.92),
    }
    (row,) = loo.summarise(folds, ["Fuzzers"])
    assert row["reference_detection"] == 0.10 and row["held_out_detection"] == 0.02
    assert row["drop"] == pytest.approx(0.08)
    assert row["seen_families_detection"] == 0.92
    assert row["reference_on_seen_families"] == 0.90  # DoS only, not the pooled 0.50
    assert row["top_attribution"] == "Exploits"
