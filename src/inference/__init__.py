"""Serving-side inference: bundle loading, feature transform, prediction.

Deliberately depends only on numpy + xgboost (no scikit-learn, no pickles,
no src.config) so it can be packaged into a small Lambda and so the bundle
is the single source of truth for feature order, class order and transforms.
"""
