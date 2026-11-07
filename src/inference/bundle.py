"""
Inference bundle: one directory = one deployable model release.

    <bundle_dir>/
        bundle.json   feature order, class order, categorical vocabularies,
                      scaler parameters, best iteration, version, provenance
        model.ubj     native XGBoost booster

Produced by src/export_bundle.py from the training artifacts. The transform
here must reproduce src/preprocess.py exactly; tests/test_bundle_parity.py
checks that against the saved processed splits.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np
import xgboost as xgb

BUNDLE_SCHEMA = "drift-anchor/inference-bundle/v1"


class FeatureError(ValueError):
    """A feature record cannot be transformed (missing or non-numeric value)."""


def _version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for piece in version.split(".")[:3]:
        digits = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits or 0))
    return tuple(parts)


@dataclass
class InferenceBundle:
    version: str
    feature_names: list[str]
    class_names: list[str]
    categorical: dict[str, list[str]]       # column -> vocabulary (index = code)
    scaled_columns: list[str]
    scaler_center: np.ndarray
    scaler_scale: np.ndarray
    best_iteration: int
    booster: xgb.Booster
    metadata: dict[str, Any]

    # ── loading ──────────────────────────────────────────────────────────────
    @classmethod
    def load(cls, bundle_dir: str | Path) -> "InferenceBundle":
        bundle_dir = Path(bundle_dir)
        spec = json.loads((bundle_dir / "bundle.json").read_text(encoding="utf-8"))
        if spec.get("schema") != BUNDLE_SCHEMA:
            raise ValueError(f"Unsupported bundle schema: {spec.get('schema')!r}")

        booster = xgb.Booster()
        booster.load_model(str(bundle_dir / "model.ubj"))

        bundle = cls(
            version=spec["version"],
            feature_names=list(spec["feature_names"]),
            class_names=list(spec["class_names"]),
            categorical={k: list(v) for k, v in spec["categorical"].items()},
            scaled_columns=list(spec["scaler"]["columns"]),
            scaler_center=np.asarray(spec["scaler"]["center"], dtype=np.float64),
            scaler_scale=np.asarray(spec["scaler"]["scale"], dtype=np.float64),
            best_iteration=int(spec["best_iteration"]),
            booster=booster,
            metadata=spec.get("metadata", {}),
        )
        bundle._validate()
        return bundle

    def _validate(self) -> None:
        exported = self.metadata.get("xgboost_version")
        if exported and _version_tuple(xgb.__version__) < _version_tuple(exported):
            # Older XGBoost can load newer models but misread fields — e.g.
            # 3.0.x drops the per-class base_score vector, shifting every
            # probability. Refuse instead of scoring silently wrong.
            raise RuntimeError(
                f"Bundle exported with xgboost {exported}; runtime has "
                f"{xgb.__version__}. Rebuild the Lambda layer from requirements-lambda.txt."
            )
        if self.booster.num_features() != len(self.feature_names):
            raise ValueError(
                f"Booster expects {self.booster.num_features()} features, "
                f"bundle lists {len(self.feature_names)}"
            )
        unknown = set(self.categorical) - set(self.feature_names)
        if unknown:
            raise ValueError(f"Categorical columns not in feature list: {sorted(unknown)}")
        if len(self.scaler_center) != len(self.scaled_columns) or \
                len(self.scaler_scale) != len(self.scaled_columns):
            raise ValueError("Scaler parameter length mismatch")
        self._index = {name: i for i, name in enumerate(self.feature_names)}
        self._vocab = {col: {v: float(i) for i, v in enumerate(vals)}
                       for col, vals in self.categorical.items()}
        self._scaled_idx = np.array([self._index[c] for c in self.scaled_columns], dtype=int)

    # ── transform ────────────────────────────────────────────────────────────
    def transform(self, records: Sequence[Mapping[str, Any]]) -> np.ndarray:
        """
        Raw feature dicts (as produced by the sensor's FlowFeatureExtractor)
        -> float32 matrix in model feature order, encoded and scaled exactly
        as during training. Unknown categorical values encode to -1, matching
        OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1).
        """
        X = np.empty((len(records), len(self.feature_names)), dtype=np.float64)
        for r, record in enumerate(records):
            for c, name in enumerate(self.feature_names):
                if name not in record or record[name] is None:
                    raise FeatureError(f"missing feature {name!r}")
                value = record[name]
                if name in self._vocab:
                    X[r, c] = self._vocab[name].get(str(value), -1.0)
                else:
                    try:
                        X[r, c] = float(value)
                    except (TypeError, ValueError) as e:
                        raise FeatureError(f"feature {name!r} is not numeric: {value!r}") from e
        if not np.isfinite(X).all():
            raise FeatureError("non-finite feature value")
        X[:, self._scaled_idx] = (X[:, self._scaled_idx] - self.scaler_center) / self.scaler_scale
        return X.astype(np.float32)

    # ── prediction ───────────────────────────────────────────────────────────
    @property
    def iteration_range(self) -> tuple[int, int]:
        # Early stopping keeps trees past the best round; use only up to it,
        # as XGBClassifier.predict_proba does.
        return (0, self.best_iteration + 1)

    def _dmatrix(self, X: np.ndarray) -> xgb.DMatrix:
        return xgb.DMatrix(X, feature_names=self.feature_names)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        proba = self.booster.predict(self._dmatrix(X), iteration_range=self.iteration_range)
        proba = np.asarray(proba).reshape(len(X), len(self.class_names))
        return proba

    def contributions(self, X: np.ndarray) -> np.ndarray:
        """
        Per-flow TreeSHAP contributions, shape (n, n_classes, n_features + 1);
        the last column is the bias term. Native XGBoost — no shap package.
        """
        contribs = self.booster.predict(
            self._dmatrix(X), pred_contribs=True, iteration_range=self.iteration_range
        )
        return np.asarray(contribs).reshape(len(X), len(self.class_names), len(self.feature_names) + 1)

    def top_contributions(self, contrib_row: np.ndarray, class_idx: int, k: int = 5) -> list[dict]:
        """Top-k features pushing this flow toward class_idx (by |SHAP value|)."""
        values = contrib_row[class_idx, :-1]
        order = np.argsort(-np.abs(values))[:k]
        return [{"feature": self.feature_names[i], "shap": float(values[i])} for i in order]
