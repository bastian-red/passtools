import pytest

from passtools.hibp import HibpError
from passtools.web import create_app


@pytest.fixture
def client():
    app = create_app({"TESTING": True})
    return app.test_client()


def test_index_serves_page(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"passtools" in res.data


def test_analyze_requires_password(client):
    res = client.post("/api/analyze", json={})
    assert res.status_code == 400


def test_analyze_returns_result(client):
    res = client.post("/api/analyze", json={"password": "password"})
    assert res.status_code == 200
    data = res.get_json()
    assert data["zxcvbn_score"] <= 1
    assert data["pwned_count"] is None  # HIBP not requested


def test_analyze_with_hibp(client, monkeypatch):
    class FakeClient:
        def check_password(self, password):
            return 1234

    monkeypatch.setattr("passtools.web.routes.HibpClient", FakeClient)
    res = client.post("/api/analyze", json={"password": "password", "check_hibp": True})
    data = res.get_json()
    assert data["pwned_count"] == 1234
    assert data["pwned"] is True


def test_analyze_hibp_failure_degrades(client, monkeypatch):
    class FailingClient:
        def check_password(self, password):
            raise HibpError("offline")

    monkeypatch.setattr("passtools.web.routes.HibpClient", FailingClient)
    res = client.post("/api/analyze", json={"password": "password", "check_hibp": True})
    assert res.status_code == 200
    assert "hibp_error" in res.get_json()


def test_generate_password(client):
    res = client.post("/api/generate", json={"length": 24, "count": 3})
    data = res.get_json()
    assert len(data["results"]) == 3
    assert all(len(p) == 24 for p in data["results"])


def test_generate_passphrase(client):
    res = client.post("/api/generate", json={"passphrase": True, "words": 4, "count": 2})
    data = res.get_json()
    assert len(data["results"]) == 2
    assert all(len(p.split("-")) == 4 for p in data["results"])


def test_generate_invalid_options_returns_400(client):
    res = client.post(
        "/api/generate",
        json={"lower": False, "upper": False, "digits": False, "symbols": False},
    )
    assert res.status_code == 400
    assert "error" in res.get_json()


def test_generate_count_clamped(client):
    res = client.post("/api/generate", json={"count": 999})
    assert len(res.get_json()["results"]) == 20  # clamped to max
