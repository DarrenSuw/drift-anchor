"""src/support_floor.py: masking categorical values too rare to be evidence."""
import numpy as np

from src import support_floor as sf
from src.train_select import NORMAL

COLS = ["dur", "proto", "service", "state"]


def _X():
    # service code 3 appears 5 times (rare), code 0 appears 200 times; proto all common.
    n = 205
    X = np.zeros((n, 4), dtype=np.float32)
    X[:, 0] = np.arange(n)
    X[:5, 2] = 3
    X[:, 3] = 1
    X[0, 3] = -1  # already unknown: never "rare"
    return X


def test_rare_codes_come_from_training_counts():
    rare = sf.rare_codes(_X(), COLS, min_support=100)
    assert rare == {"proto": [], "service": [3], "state": []}


def test_mask_rare_maps_rare_codes_to_unknown_and_copies():
    X = _X()
    out = sf.mask_rare(X, COLS, {"service": [3]})
    assert (out[:5, 2] == sf.UNKNOWN).all() and (out[5:, 2] == 0).all()
    assert (X[:5, 2] == 3).all()  # input untouched
    assert np.array_equal(out[:, [0, 1, 3]], X[:, [0, 1, 3]])


def test_describe_reports_support_and_attack_share():
    X = _X()
    y = np.full(len(X), NORMAL)
    y[:5] = 2  # the rare value is always an attack, like ssl in UNSW-NB15
    vocab = {"service": ["-", "dhcp", "dns", "ssl"]}
    (row,) = sf.describe({"service": [3]}, vocab, X, y, COLS)
    assert row == {"column": "service", "value": "ssl", "train_rows": 5, "train_attack_share": 1.0}
