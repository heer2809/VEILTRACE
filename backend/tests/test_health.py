"""Tests for Phase 1 health endpoint and security primitives."""

from __future__ import annotations


def test_health_endpoint_returns_database_status(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["app_name"] == "VEILTRACE"
    assert data["database_connected"] is True
    assert isinstance(data["models"], list)
    assert len(data["models"]) == 2
    assert data["uptime_seconds"] >= 0
