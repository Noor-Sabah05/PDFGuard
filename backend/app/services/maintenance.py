import logging
import sqlite3
from collections.abc import Callable

from backend.app.config import Settings
from backend.app.db.connection import transaction
from backend.app.repository.cases import CaseRepository
from backend.app.repository.results import ResultRepository
from backend.app.repository.rules import RuleConfigRepository
from backend.app.repository.sessions import SessionRepository
from backend.app.services.analysis import AnalysisOutcome
from backend.app.services.audit import AuditAction, AuditService
from backend.app.services.staging import StagingArea
from backend.security_engine.risk_score import ENGINE_VERSION

log = logging.getLogger("pdfguard.maintenance")


class MaintenanceService:
    def __init__(self, conn: sqlite3.Connection, staging: StagingArea, settings: Settings, clock: Callable[[], int]):
        self.conn = conn
        self.staging = staging
        self.settings = settings
        self.clock = clock
        self.cases = CaseRepository(conn)
        self.results = ResultRepository(conn)
        self.rules = RuleConfigRepository(conn)
        self.sessions = SessionRepository(conn)
        self.audit = AuditService(conn, clock)

    def run_startup(self) -> dict:
        """Only safe while no analysis or upload is running, i.e. before a single server process takes requests."""
        summary = {
            "interrupted_cases": self.recover_interrupted(),
            "expired_files": self.purge_expired(),
            "orphaned_files": self.sweep_orphans(),
            "expired_sessions": self.sessions.delete_expired(self.clock(), self.settings.session_idle_seconds),
        }
        if any(summary.values()):
            self.audit.record(AuditAction.SYSTEM_RECOVERY, "success", detail=summary)
            log.info("startup recovery %s", summary)
        return summary

    def recover_interrupted(self) -> int:
        """A case still processing at startup was cut off by a crash: mark it failed with an explanation."""
        stuck = self.cases.list_in_flight()
        for case in stuck:
            outcome = AnalysisOutcome.from_reason("interrupted")
            now = self.clock()
            with transaction(self.conn):
                self.results.add(
                    case_id=case["id"],
                    rule_version=self.rules.get_current()["version"],
                    engine_version=ENGINE_VERSION,
                    status=outcome.status,
                    risk_score=None,
                    severity=None,
                    result=outcome.result,
                    latency_ms=None,
                    created_by=None,
                    now=now,
                )
                self.cases.update_status(case["id"], outcome.status, now)
                self.audit.record(
                    AuditAction.CASE_ANALYZE,
                    "failure",
                    target_type="case",
                    target_id=case["id"],
                    detail={"status": outcome.status, "reason": "interrupted"},
                )
        return len(stuck)

    def purge_expired(self) -> int:
        """Deletes staged files past their retention date. Case records and evidence are kept."""
        now = self.clock()
        purged = 0
        for case in self.cases.expired_staged(now):
            with transaction(self.conn):
                if not self.cases.release_staged(case["id"], now):
                    continue
                self.staging.discard(case["staged_name"])
                self.audit.record(AuditAction.FILE_EXPIRED, "success", target_type="case", target_id=case["id"])
            purged += 1
        return purged

    def sweep_orphans(self) -> int:
        """Removes partial or unreferenced files, and forgets references to files that no longer exist."""
        references = self.cases.staged_references()
        wanted = {name for _, name in references}
        removed = 0
        for filename in self.staging.list_files():
            if filename not in wanted:
                self.staging.remove_file(filename)
                removed += 1
        for case_id, name in references:
            if not self.staging.path(name).is_file():
                self.cases.clear_staged(case_id, self.clock())
        return removed
