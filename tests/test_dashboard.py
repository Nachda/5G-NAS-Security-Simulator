"""Tests des routes du tableau de bord (nécessitent Flask)."""
import time
import pytest

flask = pytest.importorskip("flask")
from dashboard.app import app


def test_dashboard_homepage_loads():
    client = app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert b"Console UE" in response.data
    assert b"Console gNodeB" in response.data


def test_dashboard_exposes_live_events_and_final_metrics():
    client = app.test_client()
    started = client.post("/api/run/network")
    assert started.status_code == 202
    run_id = started.get_json()["run_id"]
    deadline = time.time() + 8
    latest = None
    while time.time() < deadline:
        latest = client.get(f"/api/run/{run_id}").get_json()
        if latest["events"]:
            break
        time.sleep(.05)
    assert latest is not None and latest["events"]
    while latest["status"] == "running" and time.time() < deadline:
        time.sleep(.05)
        latest = client.get(f"/api/run/{run_id}").get_json()
    assert latest["status"] == "completed"
    assert latest["result"]["success"] is True
    assert latest["result"]["metrics"]["packets_sent"] == 2


def test_dashboard_sse_stream_endpoint():
    client = app.test_client()
    started = client.post("/api/run/network")
    assert started.status_code == 202
    run_id = started.get_json()["run_id"]
    response = client.get(f"/api/run/{run_id}/stream", buffered=False)
    assert response.status_code == 200
    assert response.mimetype == "text/event-stream"
    first_chunk = next(response.response).decode("utf-8")
    # Le flux peut d'abord envoyer un keep-alive si le thread n'a pas encore émis.
    deadline = time.time() + 5
    chunks = first_chunk
    while "data:" not in chunks and time.time() < deadline:
        chunks += next(response.response).decode("utf-8")
    assert "data:" in chunks
    response.close()
