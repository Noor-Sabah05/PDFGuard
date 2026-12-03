"""Step 2: repository behaviour (users, sessions, cases, results, rules)."""

import sqlite3

import pytest

from backend.app.db.connection import transaction
from backend.app.repository.base import DuplicateError
from backend.app.repository.cases import CaseRepository
from backend.app.repository.results import ResultRepository
from backend.app.repository.rules import RuleConfigRepository
from backend.app.repository.sessions import SessionRepository
from backend.app.repository.users import UserRepository

SHA_A, SHA_B = "a" * 64, "b" * 64


@pytest.fixture
def user(conn):
    return UserRepository(conn).create(username="alice", password_hash="h", role="analyst", now=100)


@pytest.fixture
def rule(conn):
    return RuleConfigRepository(conn).create_version(
        weights={"/JS": 20}, thresholds={"medium": 30, "high": 70}, reason="seed", created_by=None, now=100
    )


def _case(conn, owner, sha=SHA_A, name="a.pdf", status="queued", now=100, **kw):
    return CaseRepository(conn).create(
        owner_id=owner["id"],
        original_filename=name,
        sha256=sha,
        size_bytes=10,
        status=status,
        staged_name=kw.get("staged_name"),
        staged_expires_at=kw.get("expires"),
        now=now,
    )


def test_user_ids_are_random_and_server_generated(conn):
    repo = UserRepository(conn)
    a = repo.create(username="a", password_hash="h", role="viewer", now=1)
    b = repo.create(username="b", password_hash="h", role="viewer", now=1)
    assert a["id"] != b["id"] and len(a["id"]) == 32


def test_username_unique_case_insensitive(conn):
    repo = UserRepository(conn)
    repo.create(username="Alice", password_hash="h", role="viewer", now=1)
    with pytest.raises(DuplicateError):
        repo.create(username="alice", password_hash="h", role="viewer", now=1)
    assert repo.get_by_username("ALICE")["username"] == "Alice"


def test_invalid_role_rejected_by_database(conn):
    with pytest.raises(sqlite3.IntegrityError):
        UserRepository(conn).create(username="x", password_hash="h", role="superuser", now=1)


def test_sql_injection_in_username_is_just_data(conn):
    repo = UserRepository(conn)
    repo.create(username="victim", password_hash="h", role="viewer", now=1)
    assert repo.get_by_username("' OR '1'='1") is None
    assert repo.get_by_username("victim'; DROP TABLE users; --") is None
    assert repo.get_by_username("victim") is not None


def test_failed_logins_lock_account_then_counter_restarts(conn, user):
    repo = UserRepository(conn)
    for _ in range(2):
        u = repo.register_failed_login(user["id"], now=1000, max_failures=3, lockout_seconds=600)
    assert u["failed_attempts"] == 2 and u["locked_until"] == 0
    u = repo.register_failed_login(user["id"], now=1000, max_failures=3, lockout_seconds=600)
    assert u["locked_until"] == 1600 and u["failed_attempts"] == 0


def test_successful_login_clears_failures_and_lock(conn, user):
    repo = UserRepository(conn)
    repo.register_failed_login(user["id"], now=1, max_failures=1, lockout_seconds=600)
    repo.register_successful_login(user["id"], now=2000)
    u = repo.get_by_id(user["id"])
    assert u["failed_attempts"] == 0 and u["locked_until"] == 0 and u["last_login_at"] == 2000


def test_count_active_admins(conn):
    repo = UserRepository(conn)
    admin = repo.create(username="root", password_hash="h", role="admin", now=1)
    repo.create(username="op", password_hash="h", role="analyst", now=1)
    assert repo.count_active_admins() == 1
    repo.set_active(admin["id"], False, now=2)
    assert repo.count_active_admins() == 0


def test_session_lifecycle_and_expiry(conn, user):
    repo = SessionRepository(conn)
    repo.create(token_hash="t1", user_id=user["id"], csrf_token="c1", now=100, expires_at=1000)
    repo.create(token_hash="t2", user_id=user["id"], csrf_token="c2", now=100, expires_at=100000)
    repo.touch("t2", now=5000)
    assert repo.get("t2")["last_seen_at"] == 5000
    # t1 past absolute expiry; t2 fresh
    assert repo.delete_expired(now=6000, idle_seconds=3600) == 1
    assert repo.get("t1") is None and repo.get("t2") is not None
    # t2 now idle too long
    assert repo.delete_expired(now=9000, idle_seconds=3600) == 1
    assert repo.get("t2") is None


def test_delete_sessions_for_user(conn, user):
    repo = SessionRepository(conn)
    for t in ("t1", "t2"):
        repo.create(token_hash=t, user_id=user["id"], csrf_token="c", now=1, expires_at=99)
    assert repo.delete_for_user(user["id"]) == 2


def test_same_owner_same_file_is_unique_but_other_owner_allowed(conn, user):
    other = UserRepository(conn).create(username="bob", password_hash="h", role="analyst", now=1)
    _case(conn, user)
    with pytest.raises(DuplicateError):
        _case(conn, user)
    _case(conn, other)  # different owner, same bytes: fine


def test_soft_delete_hides_case_and_frees_unique_slot(conn, user):
    repo = CaseRepository(conn)
    case = _case(conn, user)
    repo.soft_delete(case["id"], now=200)
    assert repo.get(case["id"]) is None
    assert repo.get(case["id"], include_deleted=True)["deleted_at"] == 200
    assert repo.find_by_owner_and_sha(user["id"], SHA_A) is None
    _case(conn, user)  # can be submitted again


def test_list_filters_and_pagination(conn, user, rule):
    repo, results = CaseRepository(conn), ResultRepository(conn)
    c1 = _case(conn, user, SHA_A, "invoice.pdf", now=100)
    c2 = _case(conn, user, SHA_B, "report.pdf", now=200)
    results.add(
        case_id=c1["id"],
        rule_version=rule["version"],
        engine_version="1.0",
        status="completed",
        risk_score=80,
        severity="high",
        result={},
        latency_ms=5,
        created_by=user["id"],
        now=300,
    )
    rows, total = repo.list()
    assert total == 2 and [r["id"] for r in rows] == [c2["id"], c1["id"]]  # newest first
    assert repo.list(severity="high")[1] == 1
    assert repo.list(owner_id="someone-else")[1] == 0
    assert repo.list(search="invoice")[1] == 1
    assert len(repo.list(limit=1)[0]) == 1
    assert len(repo.list(limit=10_000)[0]) == 2  # clamped, not an error


def test_search_wildcards_are_literal(conn, user):
    repo = CaseRepository(conn)
    _case(conn, user, SHA_A, "plain.pdf")
    _case(conn, user, SHA_B, "100%_done.pdf")
    assert repo.list(search="%")[1] == 1
    assert repo.list(search="_")[1] == 1
    assert repo.list(search="' OR 1=1 --")[1] == 0


def test_only_queued_and_processing_cases_count_as_in_flight(conn, user):
    repo = CaseRepository(conn)
    stuck = _case(conn, user, SHA_A, status="processing")
    _case(conn, user, SHA_B, status="completed")
    assert [case["id"] for case in repo.list_in_flight()] == [stuck["id"]]


def test_staged_file_cannot_be_released_while_the_case_is_processing(conn, user):
    repo = CaseRepository(conn)
    busy = _case(conn, user, SHA_A, status="processing", staged_name="a.pdf")
    idle = _case(conn, user, SHA_B, status="completed", staged_name="b.pdf")
    assert repo.release_staged(busy["id"], now=5) is False
    assert repo.release_staged(idle["id"], now=5) is True
    assert repo.release_staged(idle["id"], now=6) is False
    assert repo.begin_processing(idle["id"], now=7) is False
    assert repo.staged_references() == [(busy["id"], "a.pdf")]


def test_expired_staged_files_are_found_and_cleared(conn, user):
    repo = CaseRepository(conn)
    old = _case(conn, user, SHA_A, staged_name="old.pdf", expires=1000)
    _case(conn, user, SHA_B, staged_name="new.pdf", expires=9000)
    expired = repo.expired_staged(now=2000)
    assert [c["id"] for c in expired] == [old["id"]]
    repo.clear_staged(old["id"], now=2000)
    assert repo.expired_staged(now=2000) == []


def test_adding_result_updates_case_summary_and_keeps_history(conn, user, rule):
    cases, results = CaseRepository(conn), ResultRepository(conn)
    case = _case(conn, user)
    r1 = results.add(
        case_id=case["id"],
        rule_version=rule["version"],
        engine_version="1.0",
        status="completed",
        risk_score=0,
        severity="low",
        result={"indicators": []},
        latency_ms=3,
        created_by=user["id"],
        now=200,
    )
    r2 = results.add(
        case_id=case["id"],
        rule_version=rule["version"],
        engine_version="1.0",
        status="completed",
        risk_score=45,
        severity="medium",
        result={"indicators": ["/Launch"]},
        latency_ms=4,
        created_by=user["id"],
        now=300,
    )
    updated = cases.get(case["id"])
    assert (
        updated["latest_result_id"] == r2["id"]
        and updated["latest_severity"] == "medium"
        and updated["latest_score"] == 45
    )
    assert [r["id"] for r in results.list_for_case(case["id"])] == [r2["id"], r1["id"]]
    assert results.get_latest(case["id"])["result"] == {"indicators": ["/Launch"]}


def test_results_are_immutable_evidence(conn, user, rule):
    case = _case(conn, user)
    r = ResultRepository(conn).add(
        case_id=case["id"],
        rule_version=rule["version"],
        engine_version="1.0",
        status="completed",
        risk_score=0,
        severity="low",
        result={},
        latency_ms=1,
        created_by=None,
        now=1,
    )
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        conn.execute("UPDATE analysis_results SET risk_score = 99 WHERE id = ?", (r["id"],))
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        conn.execute("DELETE FROM analysis_results WHERE id = ?", (r["id"],))


def test_result_must_reference_existing_rule_version(conn, user):
    case = _case(conn, user)
    with pytest.raises(sqlite3.IntegrityError):
        ResultRepository(conn).add(
            case_id=case["id"],
            rule_version=999,
            engine_version="1.0",
            status="completed",
            risk_score=0,
            severity="low",
            result={},
            latency_ms=1,
            created_by=None,
            now=1,
        )


def test_rule_versions_are_appended_and_current_is_latest(conn, user):
    repo = RuleConfigRepository(conn)
    v1 = repo.create_version(weights={"/JS": 20}, thresholds={"medium": 30}, reason="seed", created_by=None, now=1)
    v2 = repo.create_version(
        weights={"/JS": 35}, thresholds={"medium": 30}, reason="raise JS", created_by=user["id"], now=2
    )
    assert v2["version"] == v1["version"] + 1
    assert repo.get_current()["weights"] == {"/JS": 35}
    assert repo.get(v1["version"])["weights"] == {"/JS": 20}  # history intact
    assert [v["version"] for v in repo.list_versions()] == [v2["version"], v1["version"]]


def test_no_rule_config_returns_none(conn):
    assert RuleConfigRepository(conn).get_current() is None


def test_transaction_rolls_back_case_when_later_step_fails(conn, user):
    cases = CaseRepository(conn)
    with pytest.raises(RuntimeError):
        with transaction(conn):
            _case(conn, user)
            raise RuntimeError("analysis step failed")
    assert cases.find_by_owner_and_sha(user["id"], SHA_A) is None

def test_history_summary_pages_omit_full_evidence(conn, user, rule):
    case = _case(conn, user)
    results = ResultRepository(conn)
    for n in range(201):
        results.add(case_id=case["id"], rule_version=rule["version"], engine_version="1",
                    status="completed", risk_score=0, severity="low", result={"indicators": []},
                    latency_ms=1, created_by=None, now=n)
    page, total = results.summary_page(case["id"])
    older, _ = results.summary_page(case["id"], 200)
    assert total == 201 and len(page) == 200 and len(older) == 1
    assert page[-1]["id"] > older[0]["id"]
    assert "result_json" not in page[0] and "result" not in page[0]
