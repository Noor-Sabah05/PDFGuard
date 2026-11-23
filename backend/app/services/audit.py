import sqlite3
from collections.abc import Callable
from enum import StrEnum

from backend.app.db.connection import transaction
from backend.app.repository.audit import AuditRepository
from backend.app.security.redaction import redact
from backend.app.util import utcnow

MAX_IP_LENGTH = 45


class AuditAction(StrEnum):
    LOGIN = "auth.login"
    LOGOUT = "auth.logout"
    LOCKOUT = "auth.lockout"
    CSRF_FAILED = "auth.csrf_failed"
    AUTHZ_DENIED = "authz.denied"
    CASE_SUBMIT = "case.submit"
    CASE_ANALYZE = "case.analyze"
    CASE_RERUN = "case.rerun"
    CASE_DELETE = "case.delete"
    CASE_EXPORT = "case.export"
    USER_CREATE = "user.create"
    PASSWORD_RESET = "user.password_reset"


class AuditService:
    def __init__(self, conn: sqlite3.Connection, clock: Callable[[], int] = utcnow):
        self.conn = conn
        self.clock = clock
        self.repo = AuditRepository(conn)

    def record(
        self,
        action: str,
        outcome: str,
        *,
        actor: dict | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        request_id: str | None = None,
        source_ip: str | None = None,
        detail: dict | None = None,
    ) -> dict:
        """Appends an event, joining the caller's transaction or opening its own."""
        fields = {
            "ts": self.clock(),
            "action": str(action),
            "outcome": outcome,
            "actor_id": actor["id"] if actor else None,
            "actor_username": actor["username"] if actor else None,
            "actor_role": actor["role"] if actor else None,
            "target_type": target_type,
            "target_id": target_id,
            "request_id": request_id,
            "source_ip": source_ip[:MAX_IP_LENGTH] if source_ip else None,
            "detail": redact(detail or {}),
        }
        if self.conn.in_transaction:
            return self.repo.append(**fields)
        with transaction(self.conn):
            return self.repo.append(**fields)
