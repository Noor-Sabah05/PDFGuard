import sqlite3
from collections.abc import Callable

from backend.app.errors import AppError, ErrorCode
from backend.app.repository.cases import CaseRepository
from backend.app.security.rbac import Permission, has_permission
from backend.app.services.audit import AuditAction, AuditService


def sees_all_cases(user: dict) -> bool:
    return has_permission(user["role"], Permission.CASE_READ_ALL)


def owner_scope(user: dict) -> str | None:
    """None means no restriction; otherwise only cases owned by this user are visible."""
    return None if sees_all_cases(user) else user["id"]


class CaseAccess:
    def __init__(self, conn: sqlite3.Connection, clock: Callable[[], int]):
        self.cases = CaseRepository(conn)
        self.audit = AuditService(conn, clock)

    def get(
        self, user: dict, case_id: str, *, action: str, request_id: str | None = None, source_ip: str | None = None
    ) -> dict:
        """Returns the case, or the same generic NOT_FOUND whether it is missing or belongs to someone else."""
        case = self.cases.get(case_id)
        if case is None:
            raise AppError(ErrorCode.NOT_FOUND)
        if case["owner_id"] != user["id"] and not sees_all_cases(user):
            self.audit.record(
                AuditAction.AUTHZ_DENIED,
                "denied",
                actor=user,
                target_type="case",
                target_id=case_id,
                detail={"action": action},
                request_id=request_id,
                source_ip=source_ip,
            )
            raise AppError(ErrorCode.NOT_FOUND)
        return case
