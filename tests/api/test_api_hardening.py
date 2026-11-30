import json
import logging
import uuid

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.log_redaction import REDACTED, RedactingFilter, install_log_redaction, redact_text
from backend.app.main import create_app
from backend.app.repository.audit import AuditRepository
from backend.app.repository.cases import CaseRepository
from backend.app.security.rate_limit import RateLimiter
from tests.api.conftest import PASSWORD
from tests.api.helpers import FakeEngine, audit_events, case_rows, post_pdf, staged_files
from tests.api.pdf_factory import build_pdf

EIGHT_DAYS = 8 * 24 * 3600


@pytest.fixture
def settings(tmp_path):
    return Settings(
        data_dir=tmp_path / "data",
        rate_limit_login=6,
        rate_limit_analysis=3,
        rate_limit_export=2,
        rate_limit_sensitive=3,
    )


@pytest.fixture
def engine(use_engine):
    return use_engine(FakeEngine())


@pytest.fixture
def alice(make_user, login):
    make_user("alice", "analyst")
    return login("alice")


def upload(who, marker):
    return post_pdf(*who, build_pdf("benign", marker), filename=f"{marker}.pdf")


def try_login(client, username="alice", password=PASSWORD):
    return client.post("/auth/login", json={"username": username, "password": password})


def restart(settings, clock):
    """Builds a fresh application on the same data directory and runs its startup recovery."""
    application = create_app(settings)
    application.state.clock = clock
    with TestClient(application):
        pass
    return application


def event_count(conn):
    return AuditRepository(conn).list()[1]


def test_limiter_blocks_after_the_limit_and_frees_up_as_the_window_slides():
    limiter = RateLimiter()
    assert all(limiter.hit("k", 3, 60, now).allowed for now in (0, 10, 20))
    blocked = limiter.hit("k", 3, 60, 30)
    assert (blocked.allowed, blocked.retry_after, blocked.first_block) == (False, 30, True)
    assert limiter.hit("k", 3, 60, 31).first_block is False
    assert limiter.hit("k", 3, 60, 60).allowed
    assert limiter.hit("k", 3, 60, 61).allowed is False
    assert limiter.hit("k", 3, 60, 61).first_block is False
    assert limiter.hit("other", 3, 60, 61).allowed


def test_limiter_memory_is_bounded():
    limiter = RateLimiter(max_keys=50)
    for i in range(500):
        limiter.hit(f"key-{i}", 5, 60, 0)
    assert len(limiter._hits) <= 50


def test_login_attempts_are_rate_limited_even_with_the_right_password(client, clock, make_user):
    make_user()
    assert all(try_login(client).status_code == 200 for _ in range(6))
    blocked = try_login(client)
    assert blocked.status_code == 429 and blocked.json()["error"]["code"] == "RATE_LIMITED"
    assert int(blocked.headers["Retry-After"]) == 300
    assert "set-cookie" not in blocked.headers
    clock.advance(300)
    assert try_login(client).status_code == 200


def test_a_flood_of_blocked_logins_creates_one_audit_event(client, conn):
    for _ in range(6):
        assert try_login(client, username="ghost").status_code == 401
    for _ in range(10):
        assert try_login(client, username="ghost").status_code == 429
    events = audit_events(conn, "ratelimit.blocked")
    assert len(events) == 1 and json.loads(events[0]["detail_json"]) == {"scope": "login"}


def test_uploads_are_limited_per_user(engine, alice, conn, make_user, login):
    assert [upload(alice, str(i)).status_code for i in range(3)] == [201, 201, 201]
    blocked = upload(alice, "4")
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers
    assert len(case_rows(conn)) == 3 and engine.calls == 3
    assert audit_events(conn, "ratelimit.blocked")[0]["actor_username"] == "alice"

    make_user("carol", "analyst")
    assert upload(login("carol"), "carols").status_code == 201


def test_reruns_share_the_analysis_limit(engine, alice):
    case_id = upload(alice, "a").json()["case"]["id"]
    headers = {"X-CSRF-Token": alice[1]}
    assert [alice[0].post(f"/cases/{case_id}/rerun", headers=headers).status_code for _ in range(3)] == [200, 200, 429]


def test_exports_are_limited(engine, alice):
    case_id = upload(alice, "a").json()["case"]["id"]
    assert [alice[0].get(f"/cases/{case_id}/export").status_code for _ in range(3)] == [200, 200, 429]


def test_sensitive_admin_actions_are_limited(make_user, login, conn):
    make_user("rootadmin", "admin")
    session, csrf = login("rootadmin")
    statuses = [
        session.put(
            "/rules?confirm=true",
            json={"reason": "limit test", "weights": {"/JS": value}},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        for value in (1, 2, 3, 4)
    ]
    assert statuses == [200, 200, 200, 429]
    assert conn.execute("SELECT COUNT(*) FROM rule_config").fetchone()[0] == 4


def test_restart_marks_interrupted_cases_failed_with_an_explanation(engine, alice, conn, settings, clock):
    done = upload(alice, "done").json()["case"]
    stuck = upload(alice, "stuck").json()["case"]
    CaseRepository(conn).update_status(stuck["id"], "processing", clock())

    restart(settings, clock)

    repo = CaseRepository(conn)
    assert repo.get(stuck["id"])["status"] == "failed" and repo.get(done["id"])["status"] == "completed"
    row = conn.execute(
        "SELECT result_json FROM analysis_results WHERE case_id = ? ORDER BY id DESC", (stuck["id"],)
    ).fetchone()
    result = json.loads(row["result_json"])
    assert result["reason"] == "interrupted" and result["explanation"] and result["recommended_action"]
    summary = json.loads(audit_events(conn, "system.recovery")[0]["detail_json"])
    assert summary["interrupted_cases"] == 1


def test_interrupted_case_can_be_rerun_after_restart(engine, alice, conn, settings, clock):
    case_id = upload(alice, "a").json()["case"]["id"]
    CaseRepository(conn).update_status(case_id, "processing", clock())

    application = restart(settings, clock)
    application.state.analysis_runner._analyze = FakeEngine()
    client = TestClient(application)
    csrf = try_login(client).json()["csrf_token"]
    response = client.post(f"/cases/{case_id}/rerun", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200 and response.json()["case"]["status"] == "completed"


def test_restart_removes_orphaned_and_partial_files_but_nothing_else(engine, alice, conn, settings, clock):
    upload(alice, "kept")
    kept = staged_files(settings)
    orphan = settings.staging_dir / f"{uuid.uuid4().hex}.pdf"
    partial = settings.staging_dir / f"{uuid.uuid4().hex}.pdf.part"
    unrelated = settings.staging_dir / "notes.txt"
    for path in (orphan, partial, unrelated):
        path.write_bytes(b"data")

    restart(settings, clock)

    assert staged_files(settings) == sorted([*kept, "notes.txt"])
    assert json.loads(audit_events(conn, "system.recovery")[0]["detail_json"])["orphaned_files"] == 2


def test_restart_forgets_files_that_have_disappeared(engine, alice, conn, settings, clock):
    upload(alice, "a")
    for path in settings.staging_dir.iterdir():
        path.unlink()
    restart(settings, clock)
    assert case_rows(conn)[0]["staged_name"] is None


def test_a_clean_restart_changes_nothing_and_data_survives(engine, alice, conn, settings, clock):
    upload(alice, "a")
    before = event_count(conn)
    application = restart(settings, clock)
    restart(settings, clock)
    assert event_count(conn) == before

    client = TestClient(application)
    assert try_login(client).status_code == 200
    assert client.get("/cases").json()["total"] == 1
    assert AuditRepository(conn).verify_chain()["ok"]


def test_expired_files_and_sessions_are_purged_but_evidence_is_kept(engine, alice, conn, settings, clock):
    case_id = upload(alice, "a").json()["case"]["id"]
    clock.advance(EIGHT_DAYS)
    restart(settings, clock)

    case = CaseRepository(conn).get(case_id)
    assert case["staged_name"] is None and case["status"] == "completed" and staged_files(settings) == []
    assert conn.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert audit_events(conn, "system.file_expired")[0]["target_id"] == case_id
    summary = json.loads(audit_events(conn, "system.recovery")[0]["detail_json"])
    assert summary["expired_files"] == 1 and summary["expired_sessions"] == 1


def test_a_running_server_also_purges_expired_files(engine, alice, conn, settings, clock, login):
    old = upload(alice, "old").json()["case"]["id"]
    clock.advance(EIGHT_DAYS)
    assert upload(login("alice"), "new").status_code == 201
    assert CaseRepository(conn).get(old)["staged_name"] is None
    assert len(staged_files(settings)) == 1


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        ("login failed password=hunter2", "hunter2"),
        ('body {"password": "two words here"}', "two words here"),
        ("csrf_token: abc123def", "abc123def"),
        ("Authorization: Bearer training-token", "training-token"),
        ("authorization=Basic dHJhaW5pbmc=", "dHJhaW5pbmc="),
        ("Cookie: pdfguard_session=Zm9vYmFy; other=1", "Zm9vYmFy"),
        ("stored scrypt$32768$8$1$c2FsdA==$aGFzaA== for user", "c2FsdA=="),
        ("GET /x?api_key=k-999&page=2", "k-999"),
    ],
)
def test_secrets_are_removed_from_log_text(line, secret):
    cleaned = redact_text(line)
    assert secret not in cleaned and REDACTED in cleaned


def test_ordinary_log_text_is_unchanged():
    line = "startup recovery {'interrupted_cases': 1} request_id=abc status=200"
    assert redact_text(line) == line


def test_application_loggers_redact_messages_and_tracebacks(app, caplog):
    logger = logging.getLogger("pdfguard.errors")
    logger.error("login failed password=%s", "hunter2")
    try:
        raise RuntimeError("token=abc123 leaked")
    except RuntimeError:
        logger.exception("unhandled")
    assert "hunter2" not in caplog.text and "abc123" not in caplog.text
    assert "RuntimeError" in caplog.text


def test_unhandled_errors_are_logged_without_secrets(app, client, caplog):
    router = APIRouter()

    @router.get("/_t/leak")
    def leak():
        raise RuntimeError("password=hunter2")

    app.include_router(router)
    response = client.get("/_t/leak")
    assert response.status_code == 500
    assert "hunter2" not in caplog.text and response.json()["error"]["request_id"] in caplog.text


@pytest.mark.parametrize(
    ("path", "expected"), [("/cases?q=my-medical-record", f"/cases?{REDACTED}"), ("/health", "/health")]
)
def test_access_log_drops_query_strings(path, expected):
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d', ("1.2.3.4:5", "GET", path, "1.1", 200), None
    )
    assert RedactingFilter().filter(record)
    assert record.args[2] == expected and "medical" not in record.getMessage()


def test_installing_redaction_twice_adds_one_filter():
    install_log_redaction()
    install_log_redaction()
    filters = logging.getLogger("uvicorn.access").filters
    assert sum(isinstance(item, RedactingFilter) for item in filters) == 1


def huge_upload(session, headers=None):
    head = b'--B\r\nContent-Disposition: form-data; name="file"; filename="a.pdf"\r\n\r\n%PDF-1.4\n'
    sent = []

    def body():
        yield head
        for _ in range(1100):
            sent.append(1)
            yield b"x" * 10_000
        yield b"\r\n--B--\r\n"

    content_type = {"content-type": "multipart/form-data; boundary=B"}
    return session.post("/cases", content=body(), headers={**content_type, **(headers or {})})


def test_upload_body_is_not_read_before_the_access_checks(client, make_user, login, settings):
    anonymous = huge_upload(client)
    assert anonymous.status_code == 401

    make_user("vince", "viewer")
    viewer, csrf = login("vince")
    assert huge_upload(viewer, {"X-CSRF-Token": csrf}).status_code == 403
    assert huge_upload(viewer).json()["error"]["code"] == "CSRF_FAILED"
    assert staged_files(settings) == []


def test_only_one_file_per_upload(engine, alice, conn):
    session, csrf = alice
    files = [("file", ("a.pdf", build_pdf(), "application/pdf")), ("file", ("b.pdf", build_pdf(), "application/pdf"))]
    response = session.post("/cases", files=files, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 400 and response.json()["error"]["code"] == "BAD_REQUEST"
    assert case_rows(conn) == [] and engine.calls == 0


def test_docs_still_describe_the_upload_field(settings, clock):
    documented = create_app(Settings(data_dir=settings.data_dir, enable_docs=True))
    schema = TestClient(documented).get("/openapi.json").json()
    body = schema["paths"]["/cases"]["post"]["requestBody"]["content"]["multipart/form-data"]["schema"]
    assert body["properties"]["file"]["format"] == "binary"
