import json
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
    RULES_CHANGE = "rules.change"
    AUDIT_VERIFY = "audit.verify"
    USER_UPDATE = "user.update"
    USER_CREATE = "user.create"
    PASSWORD_RESET = "user.password_reset"
    RATE_LIMITED = "ratelimit.blocked"
    SYSTEM_RECOVERY = "system.recovery"
    FILE_EXPIRED = "system.file_expired"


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

    def search(self, **filters) -> tuple[list[dict], int]:
        events, total = self.repo.list(**filters)
        return [event_view(event) for event in events], total

    def verify(self, actor: dict, *, request_id: str | None = None, source_ip: str | None = None) -> dict:
        result = self.repo.verify_chain()
        self.record(
            AuditAction.AUDIT_VERIFY,
            "success" if result["ok"] else "failure",
            actor=actor,
            request_id=request_id,
            source_ip=source_ip,
            detail=result,
        )
        return result


def event_view(event: dict) -> dict:
    actor = None
    if event["actor_id"]:
        actor = {"id": event["actor_id"], "username": event["actor_username"], "role": event["actor_role"]}
    return {
        "id": event["id"],
        "timestamp": event["ts"],
        "actor": actor,
        "action": event["action"],
        "outcome": event["outcome"],
        "target_type": event["target_type"],
        "target_id": event["target_id"],
        "request_id": event["request_id"],
        "source_ip": event["source_ip"],
        "detail": json.loads(event["detail_json"]),
    }
