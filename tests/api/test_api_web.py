from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from backend.app.config import ConfigError, Settings
from backend.app.main import create_app

DEV_ORIGIN = "http://localhost:3000"


@pytest.fixture
def frontend(tmp_path):
    folder = tmp_path / "frontend"
    folder.mkdir()
    (folder / "index.html").write_text("<!doctype html><title>UI</title><script src='app.js'></script>", "utf-8")
    (folder / "app.js").write_text("console.log('ok')", "utf-8")
    return folder


def build(settings, **changes) -> TestClient:
    return TestClient(create_app(replace(settings, **changes)))


def preflight(client, origin):
    headers = {"Origin": origin, "Access-Control-Request-Method": "POST"}
    headers["Access-Control-Request-Headers"] = "x-csrf-token"
    return client.options("/cases", headers=headers)


def test_frontend_files_are_served_with_a_self_only_policy(settings, frontend):
    client = build(settings, frontend_dir=frontend)
    page = client.get("/ui/")
    script = client.get("/ui/app.js")
    assert page.status_code == 200 and "<title>UI</title>" in page.text
    assert script.headers["content-type"].startswith("text/javascript")
    policy = page.headers["content-security-policy"]
    assert "default-src 'self'" in policy and "unsafe-inline" not in policy
    assert page.headers["x-content-type-options"] == "nosniff"
    assert client.get("/", follow_redirects=False).headers["location"] == "/ui/"


def test_the_api_keeps_its_strict_policy(settings, frontend):
    client = build(settings, frontend_dir=frontend)
    assert client.get("/health").headers["content-security-policy"].startswith("default-src 'none'")


def test_frontend_serving_cannot_escape_its_folder(settings, frontend):
    client = build(settings, frontend_dir=frontend)
    for path in ("/ui/../data/pdfguard.db", "/ui/%2e%2e/data/pdfguard.db", "/ui/missing.js"):
        assert client.get(path).status_code == 404


def test_without_a_frontend_folder_nothing_is_served(settings, tmp_path):
    client = build(settings, frontend_dir=tmp_path / "absent")
    assert client.get("/ui/").status_code == 404 and client.get("/").status_code == 404


def test_data_directory_inside_the_frontend_folder_is_refused(frontend):
    with pytest.raises(ConfigError):
        create_app(Settings(data_dir=frontend / "data", frontend_dir=frontend))


def test_cross_origin_access_is_off_by_default(client):
    assert "access-control-allow-origin" not in preflight(client, DEV_ORIGIN).headers


def test_only_the_listed_origin_may_send_credentials(settings):
    client = build(settings, cors_origins=(DEV_ORIGIN,))
    allowed = preflight(client, DEV_ORIGIN)
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == DEV_ORIGIN
    assert allowed.headers["access-control-allow-credentials"] == "true"
    assert "access-control-allow-origin" not in preflight(client, "http://evil.example").headers
    refused = client.get("/auth/me", headers={"Origin": DEV_ORIGIN})
    assert refused.status_code == 401 and refused.headers["access-control-allow-origin"] == DEV_ORIGIN


@pytest.mark.parametrize("value", ["*", "http://*.example.com", "localhost:3000", "http://localhost:3000/app"])
def test_unsafe_or_malformed_origins_are_rejected(monkeypatch, value):
    monkeypatch.setenv("PDFGUARD_CORS_ORIGINS", value)
    with pytest.raises(ConfigError):
        Settings.from_env()


def test_listed_origins_are_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("PDFGUARD_CORS_ORIGINS", f"{DEV_ORIGIN}, http://127.0.0.1:5173")
    assert Settings.from_env().cors_origins == (DEV_ORIGIN, "http://127.0.0.1:5173")


def test_docs_page_may_load_its_scripts_and_send_the_csrf_header(settings):
    client = build(settings, enable_docs=True)
    assert "https://cdn.jsdelivr.net" in client.get("/docs").headers["content-security-policy"]
    schema = client.get("/openapi.json").json()
    assert schema["components"]["securitySchemes"]["CsrfToken"]["name"] == "X-CSRF-Token"
    assert schema["paths"]["/cases"]["post"]["security"] == [{"CsrfToken": []}]
    assert "security" not in schema["paths"]["/auth/login"]["post"]
    assert "security" not in schema["paths"]["/cases"]["get"]
