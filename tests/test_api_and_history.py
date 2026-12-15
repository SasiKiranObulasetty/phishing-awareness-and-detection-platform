"""Integration tests for FastAPI routes, static frontend, error handling, and SQLite history."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_and_frontend_root(client: TestClient) -> None:
    root = client.get("/")
    assert root.status_code == 200
    assert "Phishing Awareness" in root.text

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    api_health = client.get("/api/health")
    assert api_health.status_code == 200
    assert api_health.json()["status"] == "ok"


def test_analyze_url_and_email_persist_to_history(client: TestClient) -> None:
    # 1. Analyze phishing URL via root alias
    url_resp = client.post(
        "/analyze-url",
        json={"url": "http://198.51.100.77/login?verify=password"},
    )
    assert url_resp.status_code == 200
    url_data = url_resp.json()
    assert url_data["verdict"] == "Phishing"
    assert url_data["id"] is not None

    # 2. Analyze safe email via /api route
    email_resp = client.post(
        "/api/analyze-email",
        json={
            "from_header": "Docs <docs@python.org>",
            "reply_to": "docs@python.org",
            "return_path": "bounces@python.org",
            "authentication_results": "spf=pass; dkim=pass; dmarc=pass",
            "subject": "Weekly digest",
            "body": "Read https://docs.python.org/3/library/email.parser.html",
        },
    )
    assert email_resp.status_code == 200
    email_data = email_resp.json()
    assert email_data["verdict"] == "Safe"
    assert email_data["id"] is not None

    # 3. Query history & filters
    all_hist = client.get("/history")
    assert all_hist.status_code == 200
    assert len(all_hist.json()) == 2

    only_phish = client.get("/api/history", params={"verdict": "Phishing"})
    assert only_phish.status_code == 200
    assert len(only_phish.json()) == 1
    assert only_phish.json()[0]["analysis_type"] == "url"

    # 4. Inspect single history record & delete it
    rec_id = url_data["id"]
    detail = client.get(f"/api/history/{rec_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == rec_id

    deleted = client.delete(f"/api/history/{rec_id}")
    assert deleted.status_code == 204
    assert client.get(f"/api/history/{rec_id}").status_code == 404


def test_api_validation_and_negative_cases(client: TestClient) -> None:
    assert client.post("/analyze-url", json={"url": "   "}).status_code == 422
    assert client.post("/analyze-url", json={"url": "javascript:alert(1)"}).status_code == 400
    assert client.post("/analyze-email", json={}).status_code == 422
    assert client.delete("/api/history/99999").status_code == 404
