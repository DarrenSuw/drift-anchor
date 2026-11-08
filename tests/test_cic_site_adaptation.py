"""scripts/cic_site_adaptation.py: the split and weighting of the site-data experiment."""
import importlib.util
from pathlib import Path

import numpy as np
import pytest

_spec_file = importlib.util.spec_from_file_location(
    "cic_site_adaptation", Path(__file__).resolve().parents[1] / "scripts" / "cic_site_adaptation.py")
ad = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(ad)


def test_time_split_takes_the_latest_rows_of_each_group():
    ts = np.array([1, 2, 3, 4, 10, 20, 30, 40], dtype=float)
    groups = np.array(["a"] * 4 + ["b"] * 4)
    val = ad.time_split(ts, groups, frac=0.25)
    assert val.tolist() == [False, False, False, True, False, False, False, True]


def test_cell_weights_give_every_source_and_class_equal_total():
    source = np.array([0] * 90 + [1] * 10)
    y = np.array([0] * 80 + [1] * 10 + [0] * 9 + [1] * 1)
    w = ad.cell_weights(source, y)
    totals = [w[(source == s) & (y == c)].sum() for s in (0, 1) for c in (0, 1)]
    assert totals == pytest.approx([totals[0]] * 4)
    assert w.sum() == pytest.approx(len(y))


def test_cell_weights_skip_empty_cells():
    source = np.zeros(4)
    y = np.array([0, 0, 0, 1])
    w = ad.cell_weights(source, y)
    assert w[y == 0].sum() == pytest.approx(w[y == 1].sum()) == pytest.approx(2.0)


def test_refused_connections_are_not_attacks_and_days_do_not_overlap():
    assert ad.NOT_ATTACKS == {"FTP-BruteForce", "DoS attacks-SlowHTTPTest"}
    assert not set(ad.TRAIN_DAYS) & set(ad.TEST_DAYS)


def test_attack_bursts_do_not_move_the_benign_cutoff():
    """Regression: the server's group holds early benign rows and a late
    attack burst. Cutting on all rows put ~all benign into validation."""
    ts = np.concatenate([np.arange(100, dtype=float), 1000 + np.arange(900, dtype=float)])
    y = np.array([0] * 100 + [1] * 900)
    groups = np.array(["victim"] * 1000)
    val = ad.validation_split(ts, groups, y, np.random.default_rng(0), frac=0.25)
    assert val[y == 0].sum() == 25 and val[:75].sum() == 0  # the last quarter of benign, by time
    assert 0.2 < val[y == 1].mean() < 0.3                     # attacks: a random quarter
