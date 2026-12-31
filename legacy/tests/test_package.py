"""Smoke tests for the archived API and worker. They need no database or network."""
import os
import sys
from pathlib import Path

import pytest

os.environ["DATABASE_URL"] = "postgresql://unused:unused@localhost:5432/unused"
os.environ["ALLOWED_TARGETS"] = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,localhost"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from api import main as api  # noqa: E402
from worker import prober  # noqa: E402


@pytest.mark.parametrize("module", [api, prober])
def test_scope(module):
    for host in ("10.1.2.3", "192.168.1.1", "localhost", "127.0.0.1"):
        assert module.is_target_allowed(host)
    for host in ("8.8.8.8", "example.com", "172.32.0.1"):
        assert not module.is_target_allowed(host)


def test_port_drift():
    assert prober.compute_port_drift([22, 80], [80, 8080]) == {"missing": [22], "surprise": [8080]}


def test_header_score():
    result = prober.score_security_headers({"X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'self'"})
    assert result["score"] == 50
    assert result["missing"] == ["strict-transport-security", "x-content-type-options"]


def test_api_routes_exist():
    paths = set(api.app.openapi()["paths"])
    assert {"/health", "/metrics"} <= paths
