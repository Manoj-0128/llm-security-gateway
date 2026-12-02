from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_workspace_assets_are_public_but_api_stays_authenticated(tmp_path):
    settings = Settings(audit_db=str(tmp_path / "audit.db"), gateway_key="test-key")
    with TestClient(create_app(settings)) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "text/html" in page.headers["content-type"]
        assert 'id="request-form"' in page.text
        assert page.headers["cache-control"] == "no-cache"
        for asset in ("styles.css", "app.js", "mark.svg"):
            assert client.get(f"/static/{asset}").status_code == 200
        assert client.get("/v1/metrics").status_code == 401
        assert client.post("/v1/scan", json={"prompt": "Hello"}).status_code == 401
        response = client.post("/v1/scan", json={"prompt": "Hello"}, headers={"X-API-Key": "test-key"})
        assert response.status_code == 200
        assert response.json()["target_called"] is False


def test_static_mount_does_not_expose_project_files(tmp_path):
    with TestClient(create_app(Settings(audit_db=str(tmp_path / "audit.db")))) as client:
        for path in ("/.env", "/static/.env", "/static/%2e%2e/config.py", "/app/config.py"):
            assert client.get(path).status_code == 404
