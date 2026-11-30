import re
import sqlite3
from collections.abc import Callable

from backend.app.db.connection import transaction
from backend.app.errors import AppError, ErrorCode
from backend.app.repository.base import DuplicateError
from backend.app.repository.sessions import SessionRepository
from backend.app.repository.users import UserRepository
from backend.app.security.passwords import hash_password, password_issues
from backend.app.security.rbac import ROLES
from backend.app.services.audit import AuditAction, AuditService
from backend.app.util import utcnow

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _validation_error(details: list[dict]) -> AppError:
    return AppError(ErrorCode.VALIDATION_ERROR, details=details)


class UserService:
    def __init__(self, conn: sqlite3.Connection, clock: Callable[[], int] = utcnow):
        self.conn = conn
        self.clock = clock
        self.users = UserRepository(conn)
        self.sessions = SessionRepository(conn)
        self.audit = AuditService(conn, clock)

    def create_user(
        self,
        *,
        username: str,
        password: str,
        role: str,
        actor: dict | None = None,
        request_id: str | None = None,
        source_ip: str | None = None,
        via: str = "api",
    ) -> dict:
        details = []
        if not USERNAME_PATTERN.match(username):
            details.append({"field": "username", "issue": "invalid_format"})
        if role not in ROLES:
            details.append({"field": "role", "issue": "invalid_role"})
        details += [{"field": "password", "issue": issue} for issue in password_issues(password, username)]
        if details:
            raise _validation_error(details)

        password_hash = hash_password(password)
        try:
            with transaction(self.conn):
                user = self.users.create(username=username, password_hash=password_hash, role=role, now=self.clock())
                self.audit.record(
                    AuditAction.USER_CREATE,
                    "success",
                    actor=actor,
                    target_type="user",
                    target_id=user["id"],
                    request_id=request_id,
                    source_ip=source_ip,
                    detail={"role": role, "via": via},
                )
        except DuplicateError:
            raise AppError(ErrorCode.CONFLICT) from None
        return user

    def reset_password(
        self,
        *,
        username: str,
        password: str,
        actor: dict | None = None,
        request_id: str | None = None,
        source_ip: str | None = None,
        via: str = "api",
        confirmed: bool = True,
    ) -> dict:
        user = self.users.get_by_username(username)
        if user is None:
            raise AppError(ErrorCode.NOT_FOUND)
        if not confirmed:
            raise AppError(ErrorCode.CONFIRMATION_REQUIRED)
        issues = password_issues(password, user["username"])
        if issues:
            raise _validation_error([{"field": "password", "issue": issue} for issue in issues])

        password_hash = hash_password(password)
        with transaction(self.conn):
            now = self.clock()
            self.users.set_password_hash(user["id"], password_hash, now)
            self.users.clear_lockout(user["id"], now)
            revoked = self.sessions.delete_for_user(user["id"])
            self.audit.record(
                AuditAction.PASSWORD_RESET,
                "success",
                actor=actor,
                target_type="user",
                target_id=user["id"],
                request_id=request_id,
                source_ip=source_ip,
                detail={"via": via, "sessions_revoked": revoked},
            )
        return self.users.get_by_id(user["id"])

    def list_users(self) -> list[dict]:
        return self.users.list_all()

    def get_user(self, user_id: str) -> dict:
        user = self.users.get_by_id(user_id)
        if user is None:
            raise AppError(ErrorCode.NOT_FOUND)
        return user

    def update_user(
        self,
        *,
        actor: dict,
        user_id: str,
        role: str | None,
        is_active: bool | None,
        confirmed: bool,
        request_id: str | None = None,
        source_ip: str | None = None,
    ) -> dict:
        user = self.get_user(user_id)
        changes = {}
        if role is not None and role != user["role"]:
            changes["role"] = {"from": user["role"], "to": role}
        if is_active is not None and bool(user["is_active"]) != is_active:
            changes["is_active"] = {"from": bool(user["is_active"]), "to": is_active}
        if not changes:
            raise _validation_error(
                [{"field": "change", "issue": "empty" if role is None and is_active is None else "no_change"}]
            )
        if user["id"] == actor["id"]:
            raise AppError(ErrorCode.CONFLICT)
        if not confirmed:
            raise AppError(ErrorCode.CONFIRMATION_REQUIRED)

        with transaction(self.conn):
            loses_admin = (
                user["is_active"]
                and user["role"] == "admin"
                and (
                    changes.get("role", {}).get("to", "admin") != "admin"
                    or changes.get("is_active", {}).get("to", True) is False
                )
            )
            if loses_admin and self.users.count_active_admins() <= 1:
                raise AppError(ErrorCode.CONFLICT)
            now = self.clock()
            if "role" in changes:
                self.users.set_role(user_id, role, now)
            if "is_active" in changes:
                self.users.set_active(user_id, is_active, now)
            detail = dict(changes)
            if is_active is False and "is_active" in changes:
                detail["sessions_revoked"] = self.sessions.delete_for_user(user_id)
            self.audit.record(
                AuditAction.USER_UPDATE,
                "success",
                actor=actor,
                target_type="user",
                target_id=user_id,
                request_id=request_id,
                source_ip=source_ip,
                detail=detail,
            )
        return self.users.get_by_id(user_id)
