import hashlib
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from typing import BinaryIO

from backend.app.config import Settings
from backend.app.db.connection import transaction
from backend.app.errors import AppError, ErrorCode
from backend.app.repository.base import DuplicateError
from backend.app.repository.cases import CaseRepository
from backend.app.repository.results import ResultRepository
from backend.app.repository.rules import RuleConfigRepository
from backend.app.services.access import CaseAccess
from backend.app.services.analysis import SUCCESS_STATUSES, AnalysisOutcome, AnalysisRunner
from backend.app.services.audit import AuditAction, AuditService
from backend.app.services.staging import StagingArea
from backend.security_engine.risk_score import ENGINE_VERSION

CHUNK_SIZE = 64 * 1024
MAX_FILENAME_LENGTH = 255
PDF_MAGIC = b"%PDF-"
SECONDS_PER_DAY = 86400

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class SubmitResult:
    case: dict
    result: dict | None
    duplicate: bool


class UploadRejected(Exception):
    def __init__(self, reason: str, code: ErrorCode, **detail):
        super().__init__(reason)
        self.reason = reason
        self.code = code
        self.detail = detail


def clean_filename(filename: str | None) -> str:
    """Display name only: no directories, no control characters. Never used to build a filesystem path."""
    name = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    return _CONTROL_CHARACTERS.sub("", name).strip()[:MAX_FILENAME_LENGTH] or "upload.pdf"


class CaseService:
    def __init__(
        self,
        conn: sqlite3.Connection,
        settings: Settings,
        clock: Callable[[], int],
        runner: AnalysisRunner,
        staging: StagingArea,
    ):
        self.conn = conn
        self.settings = settings
        self.clock = clock
        self.runner = runner
        self.staging = staging
        self.cases = CaseRepository(conn)
        self.results = ResultRepository(conn)
        self.rules = RuleConfigRepository(conn)
        self.audit = AuditService(conn, clock)
        self.access = CaseAccess(conn, clock)

    def submit_upload(
        self,
        *,
        user: dict,
        stream: BinaryIO,
        filename: str | None,
        request_id: str | None = None,
        source_ip: str | None = None,
    ) -> SubmitResult:
        meta = {"request_id": request_id, "source_ip": source_ip}
        name = clean_filename(filename)
        staged = self.staging.new_name()
        try:
            if not name.lower().endswith(".pdf"):
                raise UploadRejected("invalid_type", ErrorCode.UPLOAD_INVALID_TYPE)
            digest, size = self._stage(stream, staged)
        except UploadRejected as rejected:
            self.staging.discard(staged)
            detail = {"reason": rejected.reason, **rejected.detail}
            self.audit.record(AuditAction.CASE_SUBMIT, "failure", actor=user, detail=detail, **meta)
            raise AppError(rejected.code) from None
        except BaseException:
            self.staging.discard(staged)
            raise

        existing = self.cases.find_by_owner_and_sha(user["id"], digest)
        if existing:
            return self._duplicate(user, existing, staged, meta)

        self.staging.commit(staged)
        now = self.clock()
        try:
            with transaction(self.conn):
                case = self.cases.create(
                    owner_id=user["id"],
                    original_filename=name,
                    sha256=digest,
                    size_bytes=size,
                    status="processing",
                    staged_name=staged,
                    staged_expires_at=now + self.settings.staged_retention_days * SECONDS_PER_DAY,
                    now=now,
                )
                detail = {"size_bytes": size, "sha256": digest}
                self.audit.record(
                    AuditAction.CASE_SUBMIT,
                    "success",
                    actor=user,
                    target_type="case",
                    target_id=case["id"],
                    detail=detail,
                    **meta,
                )
        except DuplicateError:
            existing = self.cases.find_by_owner_and_sha(user["id"], digest)
            return self._duplicate(user, existing, staged, meta)
        return self.run_analysis(case, user, **meta)

    def run_analysis(
        self, case: dict, user: dict, *, request_id: str | None = None, source_ip: str | None = None
    ) -> SubmitResult:
        meta = {"request_id": request_id, "source_ip": source_ip}
        if not case["staged_name"]:
            raise AppError(ErrorCode.CONFLICT)
        rule = self.rules.get_current()
        outcome = self.runner.run(
            self.staging.path(case["staged_name"]),
            rules={"weights": rule["weights"], "thresholds": rule["thresholds"]},
        )
        if outcome.status in SUCCESS_STATUSES and not self._matches(case, rule, outcome):
            outcome = AnalysisOutcome.from_reason("integrity_mismatch", outcome.latency_ms)
        result = self._record(case, user, rule, outcome, meta)
        if outcome.status == "rejected":
            raise AppError(ErrorCode.ANALYSIS_REJECTED)
        if outcome.status == "failed":
            raise AppError(ErrorCode.ANALYSIS_UNAVAILABLE)
        return SubmitResult(case=self.cases.get(case["id"]), result=result, duplicate=False)

    def rerun(self, *, user: dict, case_id: str, request_id: str | None = None, source_ip: str | None = None):
        meta = {"request_id": request_id, "source_ip": source_ip}
        case = self.access.get(user, case_id, action="case.rerun", **meta)
        if not case["staged_name"]:
            raise AppError(ErrorCode.CONFLICT)
        if not self.staging.path(case["staged_name"]).is_file():
            self.cases.clear_staged(case_id, self.clock())
            raise AppError(ErrorCode.CONFLICT)
        if not self.cases.begin_processing(case_id, self.clock()):
            raise AppError(ErrorCode.CONFLICT)
        self.audit.record(
            AuditAction.CASE_RERUN,
            "success",
            actor=user,
            target_type="case",
            target_id=case_id,
            detail={"previous_status": case["status"]},
            **meta,
        )
        return self.run_analysis(self.cases.get(case_id), user, **meta)

    def delete(
        self, *, user: dict, case_id: str, confirmed: bool, request_id: str | None = None, source_ip: str | None = None
    ) -> None:
        meta = {"request_id": request_id, "source_ip": source_ip}
        case = self.access.get(user, case_id, action="case.delete", **meta)
        if not confirmed:
            raise AppError(ErrorCode.CONFIRMATION_REQUIRED)
        if case["status"] == "processing":
            raise AppError(ErrorCode.CONFLICT)
        now = self.clock()
        with transaction(self.conn):
            self.cases.soft_delete(case_id, now)
            self.cases.clear_staged(case_id, now)
            self.audit.record(
                AuditAction.CASE_DELETE,
                "success",
                actor=user,
                target_type="case",
                target_id=case_id,
                detail={"status": case["status"], "sha256": case["sha256"]},
                **meta,
            )
        if case["staged_name"]:
            self.staging.discard(case["staged_name"])

    def _stage(self, stream: BinaryIO, name: str) -> tuple[str, int]:
        digest, size, head = hashlib.sha256(), 0, b""
        with self.staging.part_path(name).open("wb") as out:
            while chunk := stream.read(CHUNK_SIZE):
                size += len(chunk)
                if size > self.settings.max_upload_bytes:
                    raise UploadRejected(
                        "too_large", ErrorCode.UPLOAD_TOO_LARGE, limit_bytes=self.settings.max_upload_bytes
                    )
                if len(head) < len(PDF_MAGIC):
                    head = (head + chunk)[: len(PDF_MAGIC)]
                digest.update(chunk)
                out.write(chunk)
        if size == 0 or head != PDF_MAGIC:
            raise UploadRejected("invalid_pdf", ErrorCode.UPLOAD_INVALID_PDF, size_bytes=size)
        return digest.hexdigest(), size

    def _duplicate(self, user: dict, existing: dict, staged: str, meta: dict) -> SubmitResult:
        self.staging.discard(staged)
        detail = {"duplicate": True, "sha256": existing["sha256"]}
        self.audit.record(
            AuditAction.CASE_SUBMIT,
            "success",
            actor=user,
            target_type="case",
            target_id=existing["id"],
            detail=detail,
            **meta,
        )
        return SubmitResult(case=existing, result=self.results.get_latest(existing["id"]), duplicate=True)

    @staticmethod
    def _matches(case: dict, rule: dict, outcome: AnalysisOutcome) -> bool:
        """The result must describe this exact file and be scored with the rule version we are about to record."""
        if outcome.result.get("sha256") != case["sha256"]:
            return False
        risk = outcome.result.get("risk")
        return risk is None or (
            risk.get("rule_weights") == rule["weights"] and risk.get("thresholds") == rule["thresholds"]
        )

    def _record(self, case: dict, user: dict, rule: dict, outcome: AnalysisOutcome, meta: dict) -> dict:
        risk = outcome.result.get("risk") or {}
        now = self.clock()
        with transaction(self.conn):
            result = self.results.add(
                case_id=case["id"],
                rule_version=rule["version"],
                engine_version=risk.get("engine_version", ENGINE_VERSION),
                status=outcome.status,
                risk_score=risk.get("risk_score"),
                severity=risk.get("severity"),
                result=outcome.result,
                latency_ms=outcome.latency_ms,
                created_by=user["id"],
                now=now,
            )
            self.cases.update_status(case["id"], outcome.status, now)
            if outcome.status == "rejected":
                self.cases.clear_staged(case["id"], now)
            self.audit.record(
                AuditAction.CASE_ANALYZE,
                "success" if outcome.status in SUCCESS_STATUSES else "failure",
                actor=user,
                target_type="case",
                target_id=case["id"],
                detail={
                    "status": outcome.status,
                    "severity": risk.get("severity"),
                    "risk_score": risk.get("risk_score"),
                    "rule_version": rule["version"],
                    "engine_version": result["engine_version"],
                    "reason": outcome.result.get("reason"),
                    "latency_ms": outcome.latency_ms,
                },
                **meta,
            )
        if outcome.status == "rejected":
            self.staging.discard(case["staged_name"])
        return result
