"""Tests for Phase 7: Awareness Lab educational simulations."""

from __future__ import annotations


def test_awareness_scenarios_and_quiz_grading(client):
    res = client.get("/api/v1/awareness/scenarios")
    assert res.status_code == 200
    data = res.json()
    assert len(data["scenarios"]) >= 4
    assert data["stats"]["total_attempts"] == 0

    first_id = data["scenarios"][0]["id"]
    sub_correct = client.post(
        "/api/v1/awareness/submit",
        json={"scenario_id": first_id, "selected_option_id": "a"},
    )
    assert sub_correct.status_code == 200
    graded = sub_correct.json()
    assert graded["is_correct"] is True
    assert graded["total_attempts"] == 1
    assert graded["accuracy_pct"] == 100.0
    assert len(graded["red_flags"]) >= 1

    sub_wrong = client.post(
        "/api/v1/awareness/submit",
        json={"scenario_id": first_id, "selected_option_id": "b"},
    )
    assert sub_wrong.status_code == 200
    graded2 = sub_wrong.json()
    assert graded2["is_correct"] is False
    assert graded2["total_attempts"] == 2
    assert graded2["accuracy_pct"] == 50.0
