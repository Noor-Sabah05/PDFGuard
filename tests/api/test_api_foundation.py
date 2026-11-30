"""Step 1 foundation: error contract, request IDs, security headers, config validation."""

import pytest
from fastapi import APIRouter
from pydantic import BaseModel

from backend.app.config import ConfigError, Settings
from backend.app.errors import CATALOG, AppError, ErrorCode


def test_health_ok_and_minimal(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_security_headers_and_request_id_present(client):
    r = client.get("/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Cache-Control"] == "no-store"
    assert len(r.headers["X-Request-ID"]) == 32


def test_request_id_is_server_generated_not_client_controlled(client):
    r = client.get("/health", headers={"X-Request-ID": "attacker-chosen"})
    assert r.headers["X-Request-ID"] != "attacker-chosen"


def test_unknown_route_is_generic_404(client):
    r = client.get("/no-such-route")
    assert r.status_code == 404
    err = r.json()["error"]
    assert err["code"] == "NOT_FOUND"
    assert err["request_id"] == r.headers["X-Request-ID"]


def test_wrong_method_is_405_code(client):
    r = client.post("/health")
    assert r.status_code == 405
    assert r.json()["error"]["code"] == "METHOD_NOT_ALLOWED"


def test_app_error_renders_catalog_status_and_fixed_message(app, client):
    router = APIRouter()

    @router.get("/_t/denied")
    def denied():
        raise AppError(ErrorCode.FORBIDDEN)

    app.include_router(router)
    r = client.get("/_t/denied")
    status, message = CATALOG[ErrorCode.FORBIDDEN]
    assert r.status_code == status
    assert r.json()["error"]["message"] == message


def test_validation_error_does_not_echo_input(app, client):
    router = APIRouter()

    class Body(BaseModel):
        count: int

    @router.post("/_t/validate")
    def validate(body: Body):
        return {"ok": True}

    app.include_router(router)
    r = client.post("/_t/validate", json={"count": "SECRET-VALUE-123"})
    assert r.status_code == 422
    assert "SECRET-VALUE-123" not in r.text
    err = r.json()["error"]
    assert err["code"] == "VALIDATION_ERROR"
    assert err["details"][0]["field"] == "count"


def test_unhandled_exception_hides_internals(app, client):
    router = APIRouter()

    @router.get("/_t/boom")
    def boom():
        raise RuntimeError("secret-internal-detail C:\\internal\\path")

    app.include_router(router)
    r = client.get("/_t/boom")
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "secret-internal-detail" not in r.text
    assert "Traceback" not in r.text
    # Even the 500 path carries the defensive headers and request id.
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Request-ID"] == r.json()["error"]["request_id"]


def test_every_error_code_has_a_catalog_entry():
    assert set(CATALOG) == set(ErrorCode)


def test_api_docs_disabled_by_default(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_config_rejects_bad_values(monkeypatch):
    monkeypatch.setenv("PDFGUARD_MAX_UPLOAD_BYTES", "999999999")
    with pytest.raises(ConfigError):
        Settings.from_env()
    monkeypatch.setenv("PDFGUARD_MAX_UPLOAD_BYTES", "abc")
    with pytest.raises(ConfigError):
        Settings.from_env()


def test_config_defaults_are_safe():
    s = Settings()
    assert s.enable_docs is False
    assert s.max_upload_bytes == 10 * 1024 * 1024
    assert s.db_path.name == "pdfguard.db"
