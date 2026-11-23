import json

import pytest

from backend.app import cli
from backend.app.config import Settings
from backend.app.db.connection import connect
from backend.app.errors import AppError, ErrorCode
from backend.app.repository.audit import AuditRepository
from backend.app.repository.users import UserRepository
from backend.app.security.passwords import verify_password
from backend.app.services.auth import AuthService
from backend.app.services.users import UserService
from tests.api.conftest import PASSWORD


def _details(error: pytest.ExceptionInfo) -> set[tuple[str, str]]:
    return {(item["field"], item["issue"]) for item in error.value.details}


def test_create_user_stores_a_hash_and_audits_it(conn, make_user):
    user = make_user("carol", "admin")
    assert user["password_hash"] != PASSWORD and verify_password(PASSWORD, user["password_hash"])
    event = AuditRepository(conn).list(action="user.create")[0][0]
    assert event["target_id"] == user["id"] and event["actor_id"] is None
    assert json.loads(event["detail_json"]) == {"role": "admin", "via": "test"}
    assert PASSWORD not in event["detail_json"]


def test_create_user_reports_every_validation_problem(conn, clock):
    with pytest.raises(AppError) as error:
        UserService(conn, clock).create_user(username="x!", password="short", role="root")
    assert error.value.code is ErrorCode.VALIDATION_ERROR
    assert _details(error) == {("username", "invalid_format"), ("role", "invalid_role"), ("password", "too_short")}


def test_password_equal_to_username_is_rejected(conn, clock):
    with pytest.raises(AppError) as error:
        UserService(conn, clock).create_user(username="abcdefghij", password="ABCDEFGHIJ", role="viewer")
    assert ("password", "same_as_username") in _details(error)


def test_duplicate_username_conflicts_and_leaves_no_audit_event(conn, clock, make_user):
    make_user("Dave")
    before = AuditRepository(conn).list()[1]
    with pytest.raises(AppError) as error:
        UserService(conn, clock).create_user(username="dave", password=PASSWORD, role="viewer")
    assert error.value.code is ErrorCode.CONFLICT
    assert AuditRepository(conn).list()[1] == before


def test_reset_password_changes_credentials_clears_lock_and_ends_sessions(conn, clock, settings, make_user):
    make_user("erin")
    auth = AuthService(conn, settings, clock)
    auth.login("erin", PASSWORD)
    for _ in range(settings.login_max_failures):
        try:
            auth.login("erin", "wrong-password-1")
        except AppError:
            pass
    assert UserRepository(conn).get_by_username("erin")["locked_until"] > clock()

    UserService(conn, clock).reset_password(username="erin", password="a-brand-new-password", via="test")

    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    with pytest.raises(AppError):
        auth.login("erin", PASSWORD)
    assert auth.login("erin", "a-brand-new-password").user["username"] == "erin"
    event = AuditRepository(conn).list(action="user.password_reset")[0][0]
    assert json.loads(event["detail_json"])["sessions_revoked"] == 1
    assert "a-brand-new-password" not in event["detail_json"]


def test_reset_password_unknown_user_and_weak_password(conn, clock, make_user):
    make_user("frank")
    with pytest.raises(AppError) as error:
        UserService(conn, clock).reset_password(username="ghost", password=PASSWORD)
    assert error.value.code is ErrorCode.NOT_FOUND
    with pytest.raises(AppError) as error:
        UserService(conn, clock).reset_password(username="frank", password="short")
    assert ("password", "too_short") in _details(error)


@pytest.fixture
def cli_db(monkeypatch, tmp_path):
    monkeypatch.setenv("PDFGUARD_DATA_DIR", str(tmp_path / "cli-data"))

    def open_db():
        return connect(Settings.from_env().db_path)

    return open_db


def _answers(monkeypatch, *passwords):
    queue = list(passwords)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": queue.pop(0))


def test_cli_creates_a_user_and_audits_it_as_cli(monkeypatch, cli_db, capsys):
    _answers(monkeypatch, PASSWORD, PASSWORD)
    assert cli.main(["create-user", "--username", "root", "--role", "admin"]) == 0
    assert "Created admin 'root'" in capsys.readouterr().out
    conn = cli_db()
    try:
        assert UserRepository(conn).get_by_username("root")["role"] == "admin"
        assert json.loads(AuditRepository(conn).list(action="user.create")[0][0]["detail_json"])["via"] == "cli"
    finally:
        conn.close()


def test_cli_rejects_mismatched_passwords_without_creating_anything(monkeypatch, cli_db, capsys):
    _answers(monkeypatch, PASSWORD, "something-different")
    assert cli.main(["create-user", "--username", "root", "--role", "admin"]) == 1
    assert "do not match" in capsys.readouterr().err
    assert not Settings.from_env().db_path.exists()


def test_cli_reports_weak_password_without_echoing_it(monkeypatch, cli_db, capsys):
    _answers(monkeypatch, "tiny", "tiny")
    assert cli.main(["create-user", "--username", "root", "--role", "admin"]) == 1
    captured = capsys.readouterr()
    assert "password: too_short" in captured.err and "tiny" not in captured.err.replace("too_short", "")


def test_cli_rejects_unknown_role():
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["create-user", "--username", "root", "--role", "superuser"])
    assert exit_info.value.code == 2


def test_cli_reset_password_for_existing_user(monkeypatch, cli_db, capsys):
    _answers(monkeypatch, PASSWORD, PASSWORD, "another-long-password", "another-long-password")
    cli.main(["create-user", "--username", "root", "--role", "admin"])
    assert cli.main(["reset-password", "--username", "root"]) == 0
    conn = cli_db()
    try:
        assert verify_password("another-long-password", UserRepository(conn).get_by_username("root")["password_hash"])
    finally:
        conn.close()
