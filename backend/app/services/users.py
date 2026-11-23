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
    ) -> dict:
        user = self.users.get_by_username(username)
        if user is None:
            raise AppError(ErrorCode.NOT_FOUND)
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
