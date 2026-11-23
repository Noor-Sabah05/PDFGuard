import hashlib
import json
import sqlite3
from collections.abc import Callable

from backend.app.repository.audit import AuditRepository
from backend.app.repository.cases import CaseRepository
from backend.app.repository.results import ResultRepository
from backend.app.repository.rules import RuleConfigRepository
from backend.app.security.rbac import Permission, has_permission
from backend.app.services.access import CaseAccess, owner_scope
from backend.app.services.audit import AuditAction, AuditService
from backend.app.services.views import history_item, result_view

REPORT_VERSION = 1
REPORT_NOTICE = (
    "Scores come from heuristic static rules, not from proof of malware. "
    "A file with no findings is not guaranteed safe, and the file was never executed or opened."
)


def canonical_json(data: dict) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class CaseQueryService:
    def __init__(self, conn: sqlite3.Connection, clock: Callable[[], int]):
        self.clock = clock
        self.cases = CaseRepository(conn)
        self.results = ResultRepository(conn)
        self.rules = RuleConfigRepository(conn)
        self.audit_log = AuditRepository(conn)
        self.audit = AuditService(conn, clock)
        self.access = CaseAccess(conn, clock)

    def list_cases(self, user: dict, *, status=None, severity=None, search=None, limit=50, offset=0):
        return self.cases.list(
            owner_id=owner_scope(user), status=status, severity=severity, search=search, limit=limit, offset=offset
        )

    def summary(self, user: dict) -> dict:
        return self.cases.counts(owner_scope(user))

    def detail(self, user: dict, case_id: str, **meta) -> dict:
        case = self.access.get(user, case_id, action="case.read", **meta)
        history = self.results.list_for_case(case_id)
        return {
            "case": case,
            "result": history[0] if history else None,
            "history": [history_item(item) for item in history],
            "available_actions": self._available_actions(user, case),
        }

    def export_report(self, user: dict, case_id: str, **meta) -> dict:
        case = self.access.get(user, case_id, action="case.export", **meta)
        history = self.results.list_for_case(case_id)
        latest = history[0] if history else None
        rule = self.rules.get(latest["rule_version"]) if latest else None
        events = [e for e in self.audit_log.list_for_target("case", case_id) if e["action"].startswith("case.")]
        body = {
            "report_version": REPORT_VERSION,
            "generated_at": self.clock(),
            "notice": REPORT_NOTICE,
            "case": {
                "id": case["id"],
                "filename": case["original_filename"],
                "sha256": case["sha256"],
                "size_bytes": case["size_bytes"],
                "status": case["status"],
                "created_at": case["created_at"],
            },
            "analysis": result_view(latest),
            "history": [history_item(item) for item in history],
            "rule_set": rule
            and {key: rule[key] for key in ("version", "weights", "thresholds", "reason", "created_at")},
            "audit_trail": [
                {
                    "timestamp": e["ts"],
                    "action": e["action"],
                    "outcome": e["outcome"],
                    "detail": json.loads(e["detail_json"]),
                }
                for e in events
            ],
        }
        digest = hashlib.sha256(canonical_json(body).encode("ascii")).hexdigest()
        self.audit.record(
            AuditAction.CASE_EXPORT,
            "success",
            actor=user,
            target_type="case",
            target_id=case_id,
            detail={"format": "json", "content_sha256": digest},
            **meta,
        )
        return {**body, "content_sha256": digest}

    @staticmethod
    def _available_actions(user: dict, case: dict) -> list[str]:
        busy = case["status"] == "processing"
        actions = []
        if has_permission(user["role"], Permission.CASE_RERUN) and case["staged_name"] and not busy:
            actions.append("rerun")
        if has_permission(user["role"], Permission.CASE_DELETE) and not busy:
            actions.append("delete")
        if has_permission(user["role"], Permission.CASE_EXPORT):
            actions.append("export")
        return actions
