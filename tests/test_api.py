import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import src.api.reports_store as reports_store
import src.persistence as persistence
import src.safety.allowlist as allowlist

FIXTURE = Path(__file__).parent / "fixtures" / "allowlist.yaml"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    scratch_allowlist = tmp_path / "allowlist.yaml"
    shutil.copy(FIXTURE, scratch_allowlist)
    monkeypatch.setattr(allowlist, "DEFAULT_ALLOWLIST_PATH", scratch_allowlist)
    monkeypatch.setattr(reports_store, "DEFAULT_DB_PATH", tmp_path / "reports.sqlite")
    monkeypatch.setattr(persistence, "DEFAULT_DB_PATH", tmp_path / "checkpoints.sqlite")

    from src.api.main import app

    return TestClient(app)


def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert "tracing" in response.json()


def test_get_allowlist_returns_fixture_entries(client):
    response = client.get("/allowlist")
    assert response.status_code == 200
    hosts = {entry["host"] for entry in response.json()}
    assert "staging.example.com" in hosts


def test_post_allowlist_adds_entry(client):
    response = client.post("/allowlist", json={"host": "new.example.com", "note": "added via API"})
    assert response.status_code == 200
    hosts = {entry["host"] for entry in response.json()}
    assert "new.example.com" in hosts


def test_delete_allowlist_removes_entry(client):
    client.post("/allowlist", json={"host": "temp.example.com"})
    response = client.delete("/allowlist/temp.example.com")
    assert response.status_code == 200
    hosts = {entry["host"] for entry in response.json()}
    assert "temp.example.com" not in hosts


def test_delete_allowlist_404_for_unknown_host(client):
    response = client.delete("/allowlist/does-not-exist.example.com")
    assert response.status_code == 404


def test_reports_empty_initially(client):
    response = client.get("/reports")
    assert response.status_code == 200
    assert response.json() == []


def test_report_404_for_unknown_id(client):
    response = client.get("/reports/999")
    assert response.status_code == 404


def test_scan_unauthorized_target_returns_403(client):
    response = client.post("/scan", json={"target": "evil.example.com"})
    assert response.status_code == 403
    assert "not on the allowlist" in response.json()["detail"]


def test_scan_authorized_target_produces_report(client):
    # 127.0.0.1 isn't in the fixture allowlist by default — add it first, like a real user would
    client.post("/allowlist", json={"host": "127.0.0.1"})

    response = client.post("/scan", json={"target": "127.0.0.1"})

    assert response.status_code == 200
    body = response.json()
    assert body["target"] == "127.0.0.1"
    assert "report_id" in body
    assert isinstance(body["report"], list)

    reports = client.get("/reports").json()
    assert len(reports) == 1
    assert reports[0]["target"] == "127.0.0.1"
