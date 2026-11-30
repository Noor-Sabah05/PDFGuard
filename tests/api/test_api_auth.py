import json

from backend.app.repository.audit import AuditRepository
from backend.app.repository.sessions import SessionRepository
from backend.app.repository.users import UserRepository
from backend.app.security.tokens import hash_token
from tests.api.conftest import PASSWORD


def _events(conn, **filters):
    return AuditRepository(conn).list(limit=200, **filters)[0]


def _bad_login(client, username="alice", password="wrong-password-1"):
    return client.post("/auth/login", json={"username": username, "password": password})


def test_login_sets_hardened_cookie_and_returns_session_payload(client, make_user):
    make_user()
    response = client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "pdfguard_session=" in cookie and "httponly" in cookie and "samesite=strict" in cookie
    body = response.json()
    assert body["user"]["username"] == "alice" and body["user"]["role"] == "analyst"
    assert len(body["csrf_token"]) >= 32
    assert "case.upload" in body["permissions"]
    assert "password" not in response.text and "scrypt" not in response.text
    assert response.headers["Cache-Control"] == "no-store"


def test_username_is_case_insensitive(client, make_user):
    make_user("Alice")
    assert client.post("/auth/login", json={"username": "ALICE", "password": PASSWORD}).status_code == 200


def test_raw_session_token_is_not_stored(client, conn, make_user):
    make_user()
    client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
    raw = client.cookies.get("pdfguard_session")
    sessions = SessionRepository(conn)
    assert sessions.get(raw) is None
    assert sessions.get(hash_token(raw)) is not None


def test_wrong_password_and_unknown_user_are_indistinguishable(client, make_user):
    make_user()
    wrong_password = _bad_login(client)
    unknown_user = _bad_login(client, username="nobody")
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json()["error"]["code"] == "AUTH_INVALID_CREDENTIALS"
    assert wrong_password.json()["error"]["message"] == unknown_user.json()["error"]["message"]
    assert "set-cookie" not in wrong_password.headers


def test_inactive_user_cannot_log_in(client, conn, make_user):
    user = make_user()
    UserRepository(conn).set_active(user["id"], False, now=1)
    response = client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
    assert response.status_code == 401
    assert _events(conn, action="auth.login")[0]["detail_json"] == '{"reason":"inactive"}'


def test_account_locks_after_repeated_failures_even_for_the_right_password(client, clock, make_user):
    make_user()
    for _ in range(5):
        assert _bad_login(client).status_code == 401
    locked = client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
    assert locked.status_code == 401
    assert locked.json()["error"]["code"] == "AUTH_INVALID_CREDENTIALS"

    clock.advance(901)
    assert client.post("/auth/login", json={"username": "alice", "password": PASSWORD}).status_code == 200


def test_failures_during_lockout_do_not_extend_it(client, conn, clock, make_user):
    user = make_user()
    for _ in range(5):
        _bad_login(client)
    locked_until = UserRepository(conn).get_by_id(user["id"])["locked_until"]
    for _ in range(3):
        _bad_login(client)
    assert UserRepository(conn).get_by_id(user["id"])["locked_until"] == locked_until


def test_successful_login_resets_the_failure_counter(client, conn, make_user):
    user = make_user()
    for _ in range(4):
        _bad_login(client)
    client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
    assert UserRepository(conn).get_by_id(user["id"])["failed_attempts"] == 0
    for _ in range(4):
        assert _bad_login(client).status_code == 401
    assert client.post("/auth/login", json={"username": "alice", "password": PASSWORD}).status_code == 200


def test_login_attempts_are_audited_without_secrets(client, conn, clock, make_user):
    make_user()
    _bad_login(client, username="mallory-attempt", password="hunter2-secret")
    for _ in range(5):
        _bad_login(client)
    clock.advance(901)
    client.post("/auth/login", json={"username": "alice", "password": PASSWORD})

    events = _events(conn)
    actions = [(e["action"], e["outcome"]) for e in events]
    assert ("auth.lockout", "failure") in actions
    assert ("auth.login", "success") in actions
    blob = json.dumps(events)
    for secret in (PASSWORD, "hunter2-secret", "wrong-password-1", "mallory-attempt"):
        assert secret not in blob
    assert AuditRepository(conn).verify_chain()["ok"]


def test_failed_login_audit_records_reason_and_actor(client, conn, make_user):
    user = make_user()
    _bad_login(client)
    event = _events(conn, action="auth.login")[0]
    assert event["outcome"] == "failure" and event["actor_id"] == user["id"]
    assert json.loads(event["detail_json"]) == {"reason": "bad_password"}
    assert event["request_id"] and event["source_ip"]


def test_login_input_validation_does_not_echo_values(client):
    for payload in ({"username": "a", "password": ""}, {"username": "a", "password": "x" * 129}):
        assert client.post("/auth/login", json=payload).status_code == 422
    response = client.post("/auth/login", json={"username": "a", "password": "b", "extra": "LEAKED-VALUE"})
    assert response.status_code == 422 and "LEAKED-VALUE" not in response.text


def test_me_requires_a_session(client):
    response = client.get("/auth/me")
    assert response.status_code == 401 and response.json()["error"]["code"] == "AUTH_REQUIRED"


def test_forged_cookie_is_rejected(client):
    client.cookies.set("pdfguard_session", "not-a-real-token")
    assert client.get("/auth/me").status_code == 401


def test_me_returns_identity_csrf_and_permissions(login, make_user):
    make_user(role="viewer")
    session, csrf = login()
    body = session.get("/auth/me").json()
    assert body["csrf_token"] == csrf
    assert body["permissions"] == ["case.read_all"]
    assert "password_hash" not in json.dumps(body)


def test_idle_session_expires_and_is_removed(login, conn, clock, make_user):
    make_user()
    session, _ = login()
    clock.advance(30 * 60 + 1)
    response = session.get("/auth/me")
    assert response.status_code == 401 and response.json()["error"]["code"] == "SESSION_EXPIRED"
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_activity_extends_idle_window_but_not_the_absolute_limit(login, clock, make_user):
    make_user()
    session, _ = login()
    for _ in range(23):
        clock.advance(20 * 60)
        assert session.get("/auth/me").status_code == 200
    clock.advance(20 * 60)
    response = session.get("/auth/me")
    assert response.status_code == 401 and response.json()["error"]["code"] == "SESSION_EXPIRED"


def test_deactivated_user_loses_access_immediately(login, conn, clock, make_user):
    user = make_user()
    session, _ = login()
    UserRepository(conn).set_active(user["id"], False, now=clock())
    assert session.get("/auth/me").status_code == 401


def test_logout_requires_csrf_and_audits_the_rejection(login, conn, make_user):
    make_user()
    session, _ = login()
    assert session.post("/auth/logout").status_code == 403
    assert session.post("/auth/logout", headers={"X-CSRF-Token": "wrong"}).json()["error"]["code"] == "CSRF_FAILED"
    assert session.get("/auth/me").status_code == 200
    assert [e["outcome"] for e in _events(conn, action="auth.csrf_failed")] == ["denied", "denied"]


def test_logout_ends_the_session(login, conn, make_user):
    make_user()
    session, csrf = login()
    assert session.post("/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert session.get("/auth/me").status_code == 401
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert _events(conn, action="auth.logout")[0]["outcome"] == "success"


def test_csrf_token_is_not_valid_across_sessions(login, make_user):
    make_user("alice")
    make_user("bobby")
    alice, _ = login("alice")
    _, bobby_csrf = login("bobby")
    assert alice.post("/auth/logout", headers={"X-CSRF-Token": bobby_csrf}).status_code == 403


def test_get_requests_do_not_need_csrf(login, make_user):
    make_user()
    session, _ = login()
    assert session.get("/auth/me").status_code == 200
