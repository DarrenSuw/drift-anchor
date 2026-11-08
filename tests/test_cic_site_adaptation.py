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
