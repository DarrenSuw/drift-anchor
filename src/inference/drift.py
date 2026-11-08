"""
Population Stability Index against a reference stored in the bundle.

Reference format (bundle.json "reference"):
    {"features": {name: {"type": "numeric", "edges": [...], "proportions": [...]}
                        | {"type": "categorical", "categories": [...], "proportions": [...]}},
     "attack_score": {"type": "numeric", "edges": [...], "proportions": [...]}}

Numeric edges are interior cut points (len k-1 for k bins); categorical
proportions carry one extra trailing bucket for "other". Conventional
reading: PSI < 0.1 stable, 0.1-0.25 moderate shift, > 0.25 major shift.
"""
from __future__ import annotations

from typing import Any, Iterable, Sequence

import numpy as np

EPS = 1e-4
MAX_CATEGORIES = 20


def numeric_reference(values: np.ndarray, bins: int = 10) -> dict:
    values = np.asarray(values, dtype=np.float64)
    edges = np.unique(np.quantile(values, np.linspace(0, 1, bins + 1)[1:-1]))
    return {"type": "numeric", "edges": edges.tolist(),
            "proportions": _numeric_proportions(values, edges).tolist()}


def fixed_bins_reference(values: np.ndarray, edges: Sequence[float]) -> dict:
    edges = np.asarray(edges, dtype=np.float64)
    return {"type": "numeric", "edges": edges.tolist(),
            "proportions": _numeric_proportions(np.asarray(values, dtype=np.float64), edges).tolist()}


def categorical_reference(values: Iterable[Any]) -> dict:
    values = np.asarray([str(v) for v in values])
    cats, counts = np.unique(values, return_counts=True)
    top = cats[np.argsort(-counts)][:MAX_CATEGORIES].tolist()
    return {"type": "categorical", "categories": top,
            "proportions": _categorical_proportions(values, top).tolist()}


def site_reference(records: Sequence[dict], scores: Sequence[float], categorical: Iterable[str],
                   features: Iterable[str], score_edges: Sequence[float]) -> dict:
    """A reference in the bundle's format, built from one deployment's own traffic.

    PSI against the training reference measures distance from the 2015 UNSW
    testbed, which any other network is far from on almost every feature, so
    it fires on benign and hostile traffic alike. Against a baseline of the
    site's own (assumed benign) traffic, PSI measures change at that site.
    Numeric bins are quantiles of the baseline; the attack score keeps the
    training reference's fixed edges, so score PSI stays comparable.
    """
    categorical = set(categorical)
    refs = {}
    for name in features:
        values = [r.get(name) for r in records]
        if any(v is None for v in values):
            continue
        refs[name] = (categorical_reference(values) if name in categorical
                      else numeric_reference(np.asarray(values, dtype=np.float64)))
    return {"source": f"site baseline ({len(records)} flows)", "features": refs,
            "attack_score": fixed_bins_reference(np.asarray(scores, dtype=np.float64), score_edges)}


def _numeric_proportions(values: np.ndarray, edges: np.ndarray) -> np.ndarray:
    counts = np.bincount(np.searchsorted(edges, values, side="right"), minlength=len(edges) + 1)
    return counts / max(len(values), 1)


def _categorical_proportions(values: np.ndarray, categories: list[str]) -> np.ndarray:
    index = {c: i for i, c in enumerate(categories)}
    codes = np.array([index.get(str(v), len(categories)) for v in values], dtype=int)
    return np.bincount(codes, minlength=len(categories) + 1) / max(len(values), 1)


def proportions(ref: dict, values: Sequence[Any]) -> np.ndarray:
    if ref["type"] == "numeric":
        return _numeric_proportions(np.asarray(values, dtype=np.float64), np.asarray(ref["edges"]))
    return _categorical_proportions(np.asarray(values), ref["categories"])


def psi(expected: Sequence[float], actual: Sequence[float]) -> float:
    e = np.clip(np.asarray(expected, dtype=np.float64), EPS, None)
    a = np.clip(np.asarray(actual, dtype=np.float64), EPS, None)
    return float(np.sum((a - e) * np.log(a / e)))


def feature_psi(reference: dict, columns: dict[str, Sequence[Any]]) -> dict[str, float]:
    """PSI per referenced feature present in columns."""
    return {name: psi(ref["proportions"], proportions(ref, columns[name]))
            for name, ref in reference.get("features", {}).items() if name in columns}
