import json
from types import SimpleNamespace

import pytest

from backend.app.errors import AppError
from backend.app.repository.audit import AuditRepository
from backend.app.repository.users import UserRepository
from backend.app.services.users import UserService
from tests.api.conftest import PASSWORD
from tests.api.helpers import audit_events

NEW_PASSWORD = "a-brand-new-password"


@pytest.fixture
def world(make_user, login):
    users = {
        name: make_user(name, role)
        for name, role in (("alice", "analyst"), ("vince", "viewer"), ("rootadmin", "admin"))
    }
    return SimpleNamespace(users=users, alice=login("alice"), viewer=login("vince"), admin=login("rootadmin"))


def headers(who):
    return {"X-CSRF-Token": who[1]}


def patch_user(who, user_id, body, confirm="true"):
    return who[0].patch(f"/admin/users/{user_id}?confirm={confirm}", json=body, headers=headers(who))


def reset(who, user_id, password=NEW_PASSWORD, confirm="true"):
    return who[0].post(
        f"/admin/users/{user_id}/reset-password?confirm={confirm}", json={"password": password}, headers=headers(who)
    )


def create(who, **overrides):
    body = {"username": "newhire", "password": PASSWORD, "role": "analyst", **overrides}
    return who[0].post("/admin/users", json=body, headers=headers(who))


def test_user_management_is_admin_only(world, client):
    for who in (world.alice, world.viewer):
        assert who[0].get("/admin/users").status_code == 403
        assert create(who).status_code == 403
        assert patch_user(who, world.users["alice"]["id"], {"role": "viewer"}).status_code == 403
        assert reset(who, world.users["alice"]["id"]).status_code == 403
    assert client.get("/admin/users").status_code == 401


def test_list_users_shows_state_without_secrets(world, client):
    for _ in range(5):
        client.post("/auth/login", json={"username": "alice", "password": "wrong-password-1"})
    body = world.admin[0].get("/admin/users").json()
    by_name = {user["username"]: user for user in body["items"]}
    assert set(by_name) == {"alice", "vince", "rootadmin"}
    assert by_name["alice"]["locked"] is True and by_name["vince"]["locked"] is False
    assert by_name["rootadmin"]["role"] == "admin" and by_name["rootadmin"]["is_active"] is True
    assert "password" not in json.dumps(body) and "scrypt" not in json.dumps(body)


def test_create_user_then_that_user_can_sign_in(world, client, conn):
    response = create(world.admin)
    assert (
        response.status_code == 201
        and response.json()["username"] == "newhire"
        and response.json()["role"] == "analyst"
    )
    assert "password" not in response.text
    assert client.post("/auth/login", json={"username": "newhire", "password": PASSWORD}).status_code == 200
    event = audit_events(conn, "user.create")[0]
    assert event["actor_username"] == "rootadmin" and json.loads(event["detail_json"]) == {
        "role": "analyst",
        "via": "api",
    }
    assert PASSWORD not in json.dumps(AuditRepository(conn).list(limit=200)[0])


@pytest.mark.parametrize(
    ("overrides", "status", "code"),
    [
        ({"username": "ALICE"}, 409, "CONFLICT"),
        ({"password": "short"}, 422, "VALIDATION_ERROR"),
        ({"username": "x!"}, 422, "VALIDATION_ERROR"),
        ({"role": "superuser"}, 422, "VALIDATION_ERROR"),
        ({"password": ""}, 422, "VALIDATION_ERROR"),
        ({"extra": "field"}, 422, "VALIDATION_ERROR"),
    ],
)
def test_create_user_rejects_bad_input(world, conn, overrides, status, code):
    before = len(UserRepository(conn).list_all())
    response = create(world.admin, **overrides)
    assert response.status_code == status and response.json()["error"]["code"] == code
    assert len(UserRepository(conn).list_all()) == before


def test_weak_password_error_names_the_problem_not_the_password(world):
    response = create(world.admin, password="short")
    assert response.json()["error"]["details"] == [{"field": "password", "issue": "too_short"}]
    assert "short" not in response.text.replace("too_short", "")


def test_changing_a_role_needs_confirmation_and_takes_effect_immediately(world, conn):
    alice_id = world.users["alice"]["id"]
    assert (
        patch_user(world.admin, alice_id, {"role": "admin"}, confirm="false").json()["error"]["code"]
        == "CONFIRMATION_REQUIRED"
    )
    assert world.alice[0].get("/admin/users").status_code == 403

    response = patch_user(world.admin, alice_id, {"role": "admin"})
    assert response.status_code == 200 and response.json()["role"] == "admin"
    assert world.alice[0].get("/admin/users").status_code == 200

    event = audit_events(conn, "user.update")[0]
    assert event["target_id"] == alice_id and json.loads(event["detail_json"]) == {
        "role": {"from": "analyst", "to": "admin"}
    }


def test_an_admin_cannot_change_or_deactivate_themselves(world):
    own_id = world.users["rootadmin"]["id"]
    assert patch_user(world.admin, own_id, {"role": "viewer"}).json()["error"]["code"] == "CONFLICT"
    assert patch_user(world.admin, own_id, {"is_active": False}).json()["error"]["code"] == "CONFLICT"
    assert world.admin[0].get("/admin/users").status_code == 200


def test_the_last_active_admin_cannot_be_removed(world, conn, clock):
    service = UserService(conn, clock)
    outsider = {"id": "someone-else", "username": "x", "role": "admin"}
    admin_id = world.users["rootadmin"]["id"]
    for change in ({"role": "viewer", "is_active": None}, {"role": None, "is_active": False}):
        with pytest.raises(AppError) as error:
            service.update_user(actor=outsider, user_id=admin_id, confirmed=True, **change)
        assert error.value.code.value == "CONFLICT"
    assert UserRepository(conn).count_active_admins() == 1


def test_one_admin_can_remove_another_when_one_remains(world, conn, make_user):
    other = make_user("secondadmin", "admin")
    assert patch_user(world.admin, other["id"], {"role": "analyst"}).status_code == 200
    assert UserRepository(conn).count_active_admins() == 1


def test_deactivating_a_user_ends_their_sessions_and_blocks_sign_in(world, client, conn):
    alice_id = world.users["alice"]["id"]
    assert world.alice[0].get("/auth/me").status_code == 200
    response = patch_user(world.admin, alice_id, {"is_active": False})
    assert response.status_code == 200 and response.json()["is_active"] is False
    assert world.alice[0].get("/auth/me").status_code == 401
    assert client.post("/auth/login", json={"username": "alice", "password": PASSWORD}).status_code == 401
    detail = json.loads(audit_events(conn, "user.update")[0]["detail_json"])
    assert detail["is_active"] == {"from": True, "to": False} and detail["sessions_revoked"] == 1

    assert patch_user(world.admin, alice_id, {"is_active": True}).json()["is_active"] is True
    assert client.post("/auth/login", json={"username": "alice", "password": PASSWORD}).status_code == 200


@pytest.mark.parametrize("body", [{}, {"role": "analyst"}, {"role": "root"}, {"is_admin": True}])
def test_update_user_rejects_empty_no_op_and_invalid_changes(world, body):
    response = patch_user(world.admin, world.users["alice"]["id"], body)
    assert response.status_code == 422 and response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_update_and_reset_unknown_user_are_404(world):
    assert patch_user(world.admin, "0" * 32, {"role": "viewer"}).status_code == 404
    assert reset(world.admin, "0" * 32).status_code == 404


def test_user_changes_need_a_csrf_token(world):
    alice_id = world.users["alice"]["id"]
    assert world.admin[0].patch(f"/admin/users/{alice_id}?confirm=true", json={"role": "viewer"}).status_code == 403
    assert (
        world.admin[0]
        .post("/admin/users", json={"username": "abc", "password": PASSWORD, "role": "viewer"})
        .status_code
        == 403
    )
    assert (
        world.admin[0]
        .post(f"/admin/users/{alice_id}/reset-password?confirm=true", json={"password": NEW_PASSWORD})
        .status_code
        == 403
    )


def test_password_reset_unlocks_the_account_and_replaces_the_password(world, client, conn):
    alice_id = world.users["alice"]["id"]
    for _ in range(5):
        client.post("/auth/login", json={"username": "alice", "password": "wrong-password-1"})
    assert reset(world.admin, alice_id, confirm="false").json()["error"]["code"] == "CONFIRMATION_REQUIRED"
    assert reset(world.admin, alice_id, password="short").json()["error"]["details"] == [
        {"field": "password", "issue": "too_short"}
    ]

    response = reset(world.admin, alice_id)
    assert response.status_code == 200 and response.json()["locked"] is False
    assert world.alice[0].get("/auth/me").status_code == 401
    assert client.post("/auth/login", json={"username": "alice", "password": PASSWORD}).status_code == 401
    assert client.post("/auth/login", json={"username": "alice", "password": NEW_PASSWORD}).status_code == 200
    event = audit_events(conn, "user.password_reset")[0]
    assert event["actor_username"] == "rootadmin" and NEW_PASSWORD not in event["detail_json"]


def test_audit_log_is_admin_only(world, client):
    for who in (world.alice, world.viewer):
        assert who[0].get("/admin/audit").status_code == 403
        assert who[0].post("/admin/audit/verify", headers=headers(who)).status_code == 403
    assert client.get("/admin/audit").status_code == 401


def test_audit_log_returns_structured_events_newest_first_without_hashes(world):
    body = world.admin[0].get("/admin/audit").json()
    ids = [event["id"] for event in body["items"]]
    assert ids == sorted(ids, reverse=True) and body["total"] == len(ids)
    login_event = next(
        e for e in body["items"] if e["action"] == "auth.login" and e["actor"]["username"] == "rootadmin"
    )
    assert login_event["outcome"] == "success" and login_event["actor"]["role"] == "admin"
    assert isinstance(login_event["detail"], dict) and login_event["request_id"]
    assert "hash" not in json.dumps(body)


def test_audit_filters_and_pagination(world, client):
    client.post("/auth/login", json={"username": "alice", "password": "wrong-password-1"})
    session = world.admin[0]
    failures = session.get("/admin/audit?outcome=failure").json()
    assert failures["total"] == 1 and failures["items"][0]["detail"] == {"reason": "bad_password"}
    assert session.get("/admin/audit?action=user.create").json()["total"] == 3
    alice_id = world.users["alice"]["id"]
    assert all(e["actor"]["id"] == alice_id for e in session.get(f"/admin/audit?actor_id={alice_id}").json()["items"])
    first = session.get("/admin/audit?limit=2&offset=0").json()
    assert len(first["items"]) == 2 and first["total"] > 2
    assert session.get("/admin/audit?since=99999999999").json()["total"] == 0
    assert session.get("/admin/audit?action=%27%3B%20DROP%20TABLE%20audit_events%3B--").json()["total"] == 0


@pytest.mark.parametrize("query", ["outcome=maybe", "limit=0", "limit=201", "offset=-1", "since=-5"])
def test_audit_filters_are_validated(world, query):
    assert world.admin[0].get(f"/admin/audit?{query}").status_code == 422


def test_audit_verification_reports_an_intact_chain_and_is_itself_logged(world, conn):
    response = world.admin[0].post("/admin/audit/verify", headers=headers(world.admin))
    assert response.status_code == 200 and response.json()["ok"] is True and response.json()["checked"] > 0
    assert audit_events(conn, "audit.verify")[0]["outcome"] == "success"
    assert world.admin[0].post("/admin/audit/verify").status_code == 403


def test_audit_verification_detects_tampering(world, conn):
    conn.execute("DROP TRIGGER audit_events_no_update")
    conn.execute("UPDATE audit_events SET outcome = 'failure' WHERE id = 3")
    response = world.admin[0].post("/admin/audit/verify", headers=headers(world.admin))
    assert response.json()["ok"] is False and response.json()["first_bad_id"] == 3
    assert audit_events(conn, "audit.verify")[0]["outcome"] == "failure"
