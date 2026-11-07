"""
API Gateway events must never reach the scoring / table-scan path.

The HTTP API uses payload format 2.0 (requestContext.http.method, rawPath).
Before this guard, such events skipped the /alerts branch and fell through to
a full feature-table rescan — reachable by anyone with the public URL.
"""
import json
import os
from unittest.mock import MagicMock

import pytest

os.environ.setdefault("AWS_DEFAULT_REGION", "ap-southeast-1")
from src.aws_lambda import scorer  # noqa: E402


def _v2(method, path):
    return {
        "version": "2.0",
        "routeKey": f"{method} {path}",
        "rawPath": path,
        "requestContext": {"http": {"method": method, "path": path}},
    }


def _v1(method, path):
    return {"httpMethod": method, "path": path, "requestContext": {}}


@pytest.fixture
def tables(monkeypatch):
    alerts_table = MagicMock()
    alerts_table.scan.return_value = {"Items": [{"alert_id": "a1"}]}
    other_table = MagicMock()
    fake_ddb = MagicMock()
    fake_ddb.Table.side_effect = (
        lambda name: alerts_table if name == scorer.ALERTS_TABLE else other_table
    )
    monkeypatch.setattr(scorer, "ddb", fake_ddb)
    monkeypatch.setattr(scorer, "run_inference", MagicMock(side_effect=AssertionError("scored")))
    return alerts_table, other_table


@pytest.mark.parametrize("make_event", [_v2, _v1])
def test_get_alerts_returns_bounded_page(tables, make_event):
    alerts_table, other_table = tables
    resp = scorer.lambda_handler(make_event("GET", "/alerts"), None)
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["alerts"] == [{"alert_id": "a1"}]
    alerts_table.scan.assert_called_once_with(Limit=scorer.ALERTS_PAGE_LIMIT)
    other_table.scan.assert_not_called()


@pytest.mark.parametrize("make_event", [_v2, _v1])
@pytest.mark.parametrize("method,path", [
    ("GET", "/metrics"),
    ("POST", "/feedback"),
    ("GET", "/anything"),
])
def test_other_api_routes_404_without_scanning(tables, make_event, method, path):
    alerts_table, other_table = tables
    resp = scorer.lambda_handler(make_event(method, path), None)
    assert resp["statusCode"] == 404
    other_table.scan.assert_not_called()
    alerts_table.scan.assert_not_called()
