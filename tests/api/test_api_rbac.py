import json

import pytest
from fastapi import APIRouter, Depends

from backend.app.deps import require_permission
from backend.app.repository.audit import AuditRepository
from backend.app.security.rbac import ROLE_PERMISSIONS, ROLES, Permission


def _path(permission):
    return "/_t/" + permission.value.replace(".", "_")


@pytest.fixture
def guarded_routes(app):
    router = APIRouter()
    for permission in Permission:

        @router.get(_path(permission), dependencies=[Depends(require_permission(permission))])
        def read():
            return {"secret": "protected-data"}

        @router.post(_path(permission), dependencies=[Depends(require_permission(permission))])
        def write():
            return {"changed": True}

    app.include_router(router)


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("permission", list(Permission))
def test_every_role_and_permission_pair(guarded_routes, login, make_user, role, permission):
    make_user(role=role)
    session, csrf = login()
    allowed = permission in ROLE_PERMISSIONS[role]
    get_response = session.get(_path(permission))
    post_response = session.post(_path(permission), headers={"X-CSRF-Token": csrf})
    assert get_response.status_code == post_response.status_code == (200 if allowed else 403)
    if not allowed:
        assert get_response.json()["error"]["code"] == "FORBIDDEN"
        assert "protected-data" not in get_response.text


def test_unauthenticated_requests_get_401_and_no_data(guarded_routes, client, conn):
    response = client.get(_path(Permission.CASE_READ_ALL))
    assert response.status_code == 401 and "protected-data" not in response.text
    assert AuditRepository(conn).list()[1] == 0


def test_denied_request_is_audited_with_actor_and_permission_only(guarded_routes, login, conn, make_user):
    user = make_user(role="analyst")
    session, _ = login()
    session.get(_path(Permission.RULES_WRITE))
    event = AuditRepository(conn).list(action="authz.denied")[0][0]
    assert event["outcome"] == "denied" and event["actor_id"] == user["id"] and event["actor_role"] == "analyst"
    detail = json.loads(event["detail_json"])
    assert detail["permission"] == "rules.write" and detail["method"] == "GET"
    assert "protected-data" not in event["detail_json"]
    assert event["request_id"]


def test_state_changing_request_without_csrf_is_blocked_before_the_handler(guarded_routes, login, make_user):
    make_user(role="admin")
    session, _ = login()
    response = session.post(_path(Permission.USERS_MANAGE))
    assert response.status_code == 403 and response.json()["error"]["code"] == "CSRF_FAILED"
    assert "changed" not in response.text


def test_role_change_takes_effect_on_the_next_request(guarded_routes, login, conn, clock, make_user):
    from backend.app.repository.users import UserRepository

    user = make_user(role="viewer")
    session, _ = login()
    assert session.get(_path(Permission.CASE_UPLOAD)).status_code == 403
    UserRepository(conn).set_role(user["id"], "analyst", clock())
    assert session.get(_path(Permission.CASE_UPLOAD)).status_code == 200


def test_denial_audit_chain_stays_valid(guarded_routes, login, conn, make_user):
    make_user(role="viewer")
    session, _ = login()
    for permission in Permission:
        session.get(_path(permission))
    assert AuditRepository(conn).verify_chain()["ok"]
