"""Runtime configuration read from PDFGUARD_* environment variables."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ENGINE_MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # matches security_engine.validation.MAX_FILE_SIZE
ORIGIN_PATTERN = re.compile(r"^https?://[^/\s*]+$")


class ConfigError(ValueError):
    pass


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer") from None
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_origins(name: str) -> tuple[str, ...]:
    """Comma-separated exact origins. Wildcards are refused because requests carry the session cookie."""
    origins = tuple(item.strip() for item in os.environ.get(name, "").split(",") if item.strip())
    if not all(ORIGIN_PATTERN.match(origin) for origin in origins):
        raise ConfigError(f"{name} must list origins such as http://localhost:3000 (no path, no wildcard)")
    return origins


@dataclass(frozen=True)
class Settings:
    data_dir: Path = field(default_factory=lambda: REPO_ROOT / "data")
    max_upload_bytes: int = ENGINE_MAX_UPLOAD_BYTES
    session_idle_seconds: int = 30 * 60
    session_absolute_seconds: int = 8 * 60 * 60
    login_max_failures: int = 5
    login_lockout_seconds: int = 15 * 60
    staged_retention_days: int = 7
    max_concurrent_analyses: int = 2
    analysis_timeout_seconds: int = 10
    analysis_memory_mb: int = 256
    analysis_wait_seconds: int = 15
    rate_window_seconds: int = 5 * 60
    rate_limit_login: int = 20
    rate_limit_analysis: int = 30
    rate_limit_export: int = 30
    rate_limit_sensitive: int = 60
    cookie_secure: bool = False
    enable_docs: bool = False
    frontend_dir: Path | None = None
    cors_origins: tuple[str, ...] = ()
    log_level: str = "INFO"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "pdfguard.db"

    @property
    def staging_dir(self) -> Path:
        return self.data_dir / "staging"

    @classmethod
    def from_env(cls) -> Settings:
        data_dir = os.environ.get("PDFGUARD_DATA_DIR")
        return cls(
            data_dir=Path(data_dir) if data_dir else REPO_ROOT / "data",
            max_upload_bytes=_env_int(
                "PDFGUARD_MAX_UPLOAD_BYTES", ENGINE_MAX_UPLOAD_BYTES, 1024, ENGINE_MAX_UPLOAD_BYTES
            ),
            session_idle_seconds=_env_int("PDFGUARD_SESSION_IDLE_SECONDS", 30 * 60, 60, 24 * 3600),
            session_absolute_seconds=_env_int("PDFGUARD_SESSION_ABSOLUTE_SECONDS", 8 * 3600, 300, 7 * 24 * 3600),
            login_max_failures=_env_int("PDFGUARD_LOGIN_MAX_FAILURES", 5, 1, 100),
            login_lockout_seconds=_env_int("PDFGUARD_LOGIN_LOCKOUT_SECONDS", 15 * 60, 1, 24 * 3600),
            staged_retention_days=_env_int("PDFGUARD_STAGED_RETENTION_DAYS", 7, 0, 365),
            max_concurrent_analyses=_env_int("PDFGUARD_MAX_CONCURRENT_ANALYSES", 2, 1, 8),
            analysis_timeout_seconds=_env_int("PDFGUARD_ANALYSIS_TIMEOUT_SECONDS", 10, 1, 60),
            analysis_memory_mb=_env_int("PDFGUARD_ANALYSIS_MEMORY_MB", 256, 64, 2048),
            analysis_wait_seconds=_env_int("PDFGUARD_ANALYSIS_WAIT_SECONDS", 15, 0, 60),
            rate_window_seconds=_env_int("PDFGUARD_RATE_WINDOW_SECONDS", 5 * 60, 1, 24 * 3600),
            rate_limit_login=_env_int("PDFGUARD_RATE_LIMIT_LOGIN", 20, 1, 10_000),
            rate_limit_analysis=_env_int("PDFGUARD_RATE_LIMIT_ANALYSIS", 30, 1, 10_000),
            rate_limit_export=_env_int("PDFGUARD_RATE_LIMIT_EXPORT", 30, 1, 10_000),
            rate_limit_sensitive=_env_int("PDFGUARD_RATE_LIMIT_SENSITIVE", 60, 1, 10_000),
            cookie_secure=_env_bool("PDFGUARD_COOKIE_SECURE", False),
            enable_docs=_env_bool("PDFGUARD_ENABLE_DOCS", False),
            frontend_dir=Path(os.environ.get("PDFGUARD_FRONTEND_DIR") or REPO_ROOT / "frontend"),
            cors_origins=_env_origins("PDFGUARD_CORS_ORIGINS"),
            log_level=os.environ.get("PDFGUARD_LOG_LEVEL", "INFO").upper(),
        )
