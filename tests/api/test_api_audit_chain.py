"""Step 2: audit trail integrity: chaining, tamper detection, atomicity."""

import pytest

from backend.app.db.connection import transaction
from backend.app.repository.audit import GENESIS_HASH, MAX_DETAIL_BYTES, AuditRepository
from backend.app.repository.users import UserRepository


def _append(conn, n, **kw):
    with transaction(conn):
        return AuditRepository(conn).append(
            ts=n, action=kw.pop("action", "login"), outcome=kw.pop("outcome", "success"), **kw
        )


def test_first_event_links_to_genesis_and_next_links_to_previous(conn):
    a = _append(conn, 1)
    b = _append(conn, 2)
    assert a["prev_hash"] == GENESIS_HASH
    assert b["prev_hash"] == a["hash"]
    assert len(a["hash"]) == 64


def test_verify_ok_on_untouched_chain_and_empty_chain(conn):
    repo = AuditRepository(conn)
    assert repo.verify_chain() == {"ok": True, "checked": 0, "first_bad_id": None}
    for i in range(5):
        _append(conn, i, detail={"i": i})
    assert repo.verify_chain() == {"ok": True, "checked": 5, "first_bad_id": None}


def test_verify_detects_edit_made_by_bypassing_the_trigger(conn):
    events = [_append(conn, i) for i in range(4)]
    conn.execute("DROP TRIGGER audit_events_no_update")
    conn.execute("UPDATE audit_events SET outcome = 'failure' WHERE id = ?", (events[1]["id"],))
    result = AuditRepository(conn).verify_chain()
    assert result["ok"] is False and result["first_bad_id"] == events[1]["id"]


def test_verify_detects_deleted_middle_event(conn):
    events = [_append(conn, i) for i in range(4)]
    conn.execute("DROP TRIGGER audit_events_no_delete")
    conn.execute("DELETE FROM audit_events WHERE id = ?", (events[1]["id"],))
    result = AuditRepository(conn).verify_chain()
    assert result["ok"] is False and result["first_bad_id"] == events[2]["id"]


def test_verify_detects_tampered_detail(conn):
    event = _append(conn, 1, detail={"filename": "a.pdf"})
    conn.execute("DROP TRIGGER audit_events_no_update")
    conn.execute('UPDATE audit_events SET detail_json = \'{"filename":"b.pdf"}\' WHERE id = ?', (event["id"],))
    assert AuditRepository(conn).verify_chain()["first_bad_id"] == event["id"]


def test_append_outside_transaction_is_refused(conn):
    with pytest.raises(RuntimeError):
        AuditRepository(conn).append(ts=1, action="x", outcome="success")


def test_invalid_outcome_and_oversized_detail_rejected(conn):
    with pytest.raises(ValueError):
        _append(conn, 1, outcome="maybe")
    with pytest.raises(ValueError):
        _append(conn, 1, detail={"blob": "x" * (MAX_DETAIL_BYTES + 1)})
    assert AuditRepository(conn).verify_chain()["checked"] == 0  # nothing partially written


def test_domain_change_and_audit_event_commit_or_roll_back_together(conn):
    users, audit = UserRepository(conn), AuditRepository(conn)
    with pytest.raises(RuntimeError):
        with transaction(conn):
            users.create(username="ghost", password_hash="h", role="viewer", now=1)
            audit.append(ts=1, action="user.create", outcome="success", target_type="user", target_id="ghost")
            raise RuntimeError("crash after audit append")
    assert users.get_by_username("ghost") is None
    assert audit.list()[1] == 0  # no orphan audit row for an action that never happened


def test_audit_survives_user_removal_because_it_has_no_foreign_keys(conn):
    users = UserRepository(conn)
    user = users.create(username="temp", password_hash="h", role="analyst", now=1)
    _append(conn, 1, actor_id=user["id"], actor_username="temp", actor_role="analyst")
    conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))
    assert AuditRepository(conn).list(actor_id=user["id"])[1] == 1


def test_list_filters_newest_first_and_clamps_page_size(conn):
    _append(conn, 10, action="login", outcome="success", actor_id="u1")
    _append(conn, 20, action="login", outcome="denied", actor_id="u2")
    _append(conn, 30, action="case.export", outcome="success", actor_id="u1")
    repo = AuditRepository(conn)
    rows, total = repo.list()
    assert total == 3 and [r["ts"] for r in rows] == [30, 20, 10]
    assert repo.list(actor_id="u1")[1] == 2
    assert repo.list(outcome="denied")[1] == 1
    assert repo.list(action="case.export")[1] == 1
    assert repo.list(since=15, until=25)[1] == 1
    assert len(repo.list(limit=99999)[0]) == 3
    assert repo.list(action="'; DROP TABLE audit_events; --")[1] == 0
    assert repo.verify_chain()["ok"] is True
