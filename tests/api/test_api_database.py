"""Step 2: schema, pragmas, and the database-level guarantees (append-only / immutable tables)."""

import os
import sqlite3
import stat

import pytest

from backend.app.db.connection import SCHEMA_VERSION, DatabaseError, connect, init_db, transaction
from backend.app.repository.audit import AuditRepository
from backend.app.repository.rules import RuleConfigRepository
from backend.app.repository.users import UserRepository

EXPECTED_TABLES = {"users", "sessions", "rule_config", "cases", "analysis_results", "audit_events"}


def _tables(conn):
    return {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def test_init_creates_dirs_tables_and_version(settings, conn):
    assert settings.data_dir.is_dir() and settings.staging_dir.is_dir()
    assert EXPECTED_TABLES <= _tables(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"


def test_connection_enforces_foreign_keys(conn):
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at) "
            "VALUES ('h', 'no-such-user', 'c', 1, 1, 2)"
        )


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_private_database_and_staging_permissions(settings, conn):
    assert stat.S_IMODE(settings.db_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(settings.staging_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(settings.data_dir.stat().st_mode) == 0o700


def test_init_is_idempotent_and_keeps_data(settings, conn):
    UserRepository(conn).create(username="alice", password_hash="x", role="analyst", now=1)
    init_db(settings)
    init_db(settings)
    assert UserRepository(conn).get_by_username("alice") is not None


def test_newer_database_version_is_refused(settings, conn):
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(DatabaseError):
        init_db(settings)


def _audit(conn, ts=1):
    with transaction(conn):
        return AuditRepository(conn).append(ts=ts, action="login", outcome="success")


def test_audit_rows_cannot_be_updated_or_deleted(conn):
    event = _audit(conn)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("UPDATE audit_events SET action = 'tampered' WHERE id = ?", (event["id"],))
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("DELETE FROM audit_events WHERE id = ?", (event["id"],))
    assert AuditRepository(conn).get(event["id"])["action"] == "login"


def test_rule_config_is_immutable(conn):
    version = RuleConfigRepository(conn).create_version(
        weights={"/JS": 20}, thresholds={"medium": 30}, reason="seed", created_by=None, now=1
    )
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        conn.execute("UPDATE rule_config SET reason = 'x' WHERE version = ?", (version["version"],))
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        conn.execute("DELETE FROM rule_config WHERE version = ?", (version["version"],))


def test_transaction_commits_and_rolls_back(conn):
    users = UserRepository(conn)
    with transaction(conn):
        users.create(username="kept", password_hash="x", role="viewer", now=1)
    with pytest.raises(RuntimeError):
        with transaction(conn):
            users.create(username="discarded", password_hash="x", role="viewer", now=1)
            raise RuntimeError("boom")
    assert users.get_by_username("kept") is not None
    assert users.get_by_username("discarded") is None
    assert not conn.in_transaction


def test_get_db_dependency_opens_and_closes(app, client):
    from backend.app.deps import get_db

    class FakeRequest:
        pass

    fake = FakeRequest()
    fake.app = app
    gen = get_db(fake)
    connection = next(gen)
    assert connection.execute("SELECT 1").fetchone()[0] == 1
    with pytest.raises(StopIteration):
        next(gen)
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")


def test_connect_creates_independent_connections(settings, conn):
    other = connect(settings.db_path)
    try:
        UserRepository(conn).create(username="shared", password_hash="x", role="viewer", now=1)
        assert UserRepository(other).get_by_username("shared") is not None
    finally:
        other.close()
