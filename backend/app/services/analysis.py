import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from backend.app.config import Settings
from backend.security_engine.safe_parser import SafeParserError, safe_analyze_pdf
from backend.security_engine.validation import PDFValidationError

SUCCESS_STATUSES = ("completed", "encrypted")

REJECTED_ACTION = "Treat the file as untrusted and do not open it."
FAILED_ACTION = "Retry the analysis. If it keeps failing, treat the file as untrusted."

# reason code -> (case status, explanation shown to the user)
FAILURE_REASONS = {
    "confinement": ("failed", "The isolated parser is unavailable. Ask the administrator to check the worker."),
    "validation": ("rejected", "The file failed validation and was rejected."),
    "parse_failed": ("rejected", "The file could not be parsed as a valid PDF and was rejected."),
    "timeout": ("rejected", "Analysis exceeded its time limit, so the file was rejected."),
    "memory_limit": ("rejected", "Analysis exceeded its memory limit, so the file was rejected."),
    "worker_error": ("failed", "The analysis worker failed before producing a result."),
    "integrity_mismatch": ("failed", "The analysed file did not match the stored upload."),
    "busy": ("failed", "Analysis capacity was exhausted. The file was not analysed."),
    "interrupted": ("failed", "The analysis was interrupted by a restart before it finished."),
}

ENGINE_ERROR_REASONS = {
    "Parser confinement unavailable": "confinement",
    "PDF analysis timed out": "timeout",
    "PDF analysis memory limit exceeded": "memory_limit",
    "PDF analysis failed": "parse_failed",
}


@dataclass(frozen=True)
class AnalysisOutcome:
    status: str
    result: dict
    latency_ms: int

    @classmethod
    def from_reason(cls, reason: str, latency_ms: int = 0) -> "AnalysisOutcome":
        status, explanation = FAILURE_REASONS[reason]
        action = REJECTED_ACTION if status == "rejected" else FAILED_ACTION
        result = {"status": status, "reason": reason, "explanation": explanation, "recommended_action": action}
        return cls(status=status, result=result, latency_ms=latency_ms)


class AnalysisRunner:
    """Runs the security engine with a concurrency cap. Never raises; failures become outcomes."""

    def __init__(self, settings: Settings, analyze: Callable[..., dict] = safe_analyze_pdf):
        self.settings = settings
        self._analyze = analyze
        self._gate = threading.BoundedSemaphore(settings.max_concurrent_analyses)

    def run(self, path: Path, rules: dict | None = None) -> AnalysisOutcome:
        started = time.monotonic()
        if not self._gate.acquire(timeout=self.settings.analysis_wait_seconds):
            return AnalysisOutcome.from_reason("busy")
        try:
            result = self._analyze(
                str(path),
                timeout_seconds=self.settings.analysis_timeout_seconds,
                memory_limit_mb=self.settings.analysis_memory_mb,
                rules=rules,
            )
            reason = None
        except PDFValidationError:
            reason = "validation"
        except SafeParserError as error:
            reason = ENGINE_ERROR_REASONS.get(str(error), "worker_error")
        except Exception:
            reason = "worker_error"
        finally:
            self._gate.release()

        latency_ms = int((time.monotonic() - started) * 1000)
        if reason is None and not self._is_valid(result):
            reason = "worker_error"
        if reason is not None:
            return AnalysisOutcome.from_reason(reason, latency_ms)
        return AnalysisOutcome(status=result["status"], result=result, latency_ms=latency_ms)

    @staticmethod
    def _is_valid(result) -> bool:
        return (
            isinstance(result, dict)
            and result.get("status") in SUCCESS_STATUSES
            and isinstance(result.get("sha256"), str)
        )
