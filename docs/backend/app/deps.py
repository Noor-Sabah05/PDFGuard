"""FastAPI dependencies shared by routers."""

from __future__ import annotations

import hmac
import sqlite3
from collections.abc import Callable, Iterator
from typing import Annotated

from fastapi import Depends, Request

from backend.app.config import Settings
from backend.app.db.connection import connect
from backend.app.errors import AppError, ErrorCode
from backend.app.security.rbac import Permission, has_permission
from backend.app.services.audit import AuditAction, AuditService
from backend.app.services.auth import AuthContext, AuthService
from backend.app.services.case_queries import CaseQueryService
from backend.app.services.cases import CaseService
from backend.app.services.maintenance import MaintenanceService
from backend.app.services.rules import RuleService
from backend.app.services.users import UserService

SESSION_COOKIE = "pdfguard_session"
CSRF_HEADER = "X-CSRF-Token"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def get_db(request: Request) -> Iterator[sqlite3.Connection]:
    """One short-lived connection per request, always closed."""
    conn = connect(request.app.state.settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


def get_clock(request: Request) -> Callable[[], int]:
    return request.app.state.clock


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


Db = Annotated[sqlite3.Connection, Depends(get_db)]
Clock = Annotated[Callable[[], int], Depends(get_clock)]
AppSettings = Annotated[Settings, Depends(get_settings)]


def request_meta(request: Request) -> dict:
    return {
        "request_id": getattr(request.state, "request_id", None),
        "source_ip": request.client.host if request.client else None,
    }


def get_auth_context(request: Request, conn: Db, clock: Clock, settings: AppSettings) -> AuthContext:
    context = AuthService(conn, settings, clock).authenticate(request.cookies.get(SESSION_COOKIE))
    if request.method in UNSAFE_METHODS:
        supplied = request.headers.get(CSRF_HEADER, "").encode("utf-8")
        if not hmac.compare_digest(supplied, context.session["csrf_token"].encode("utf-8")):
            AuditService(conn, clock).record(
                AuditAction.CSRF_FAILED,
                "denied",
                actor=context.user,
                detail={"method": request.method, "path": request.url.path},
                **request_meta(request),
            )
            raise AppError(ErrorCode.CSRF_FAILED)
    return context


CurrentUser = Annotated[AuthContext, Depends(get_auth_context)]


def require_permission(*permissions: Permission) -> Callable[..., AuthContext]:
    """Passes when the user holds at least one of the given permissions."""

    def dependency(request: Request, context: CurrentUser, conn: Db, clock: Clock) -> AuthContext:
        if not any(has_permission(context.user["role"], permission) for permission in permissions):
            AuditService(conn, clock).record(
                AuditAction.AUTHZ_DENIED,
                "denied",
                actor=context.user,
                detail={
                    "permission": " | ".join(str(permission) for permission in permissions),
                    "method": request.method,
                    "path": request.url.path,
                },
                **request_meta(request),
            )
            raise AppError(ErrorCode.FORBIDDEN)
        return context

    return dependency


def _enforce_limit(
    request: Request,
    conn: sqlite3.Connection,
    clock: Callable[[], int],
    scope: str,
    subject: str,
    limit: int,
    actor=None,
) -> None:
    window = request.app.state.settings.rate_window_seconds
    decision = request.app.state.rate_limiter.hit(f"{scope}:{subject}", limit, window, clock())
    if decision.allowed:
        return
    # only the first refusal in a window is audited, so a flood cannot fill the log
    if decision.first_block:
        AuditService(conn, clock).record(
            AuditAction.RATE_LIMITED, "denied", actor=actor, detail={"scope": scope}, **request_meta(request)
        )
    raise AppError(ErrorCode.RATE_LIMITED, headers={"Retry-After": str(decision.retry_after)})


def _limit_login(request: Request, conn: Db, clock: Clock, settings: AppSettings) -> None:
    subject = request.client.host if request.client else "unknown"
    _enforce_limit(request, conn, clock, "login", subject, settings.rate_limit_login)


def _limit_by_user(scope: str, setting: str) -> Callable[..., None]:
    def dependency(request: Request, context: CurrentUser, conn: Db, clock: Clock, settings: AppSettings) -> None:
        limit = getattr(settings, setting)
        _enforce_limit(request, conn, clock, scope, context.user["id"], limit, actor=context.user)

    return dependency


def _purge_expired_hourly(request: Request, conn: Db, clock: Clock, settings: AppSettings) -> None:
    if request.app.state.rate_limiter.hit("maintenance:purge", 1, 3600, clock()).allowed:
        MaintenanceService(conn, request.app.state.staging, settings, clock).purge_expired()


LIMIT_LOGIN = Depends(_limit_login)
LIMIT_ANALYSIS = Depends(_limit_by_user("analysis", "rate_limit_analysis"))
LIMIT_EXPORT = Depends(_limit_by_user("export", "rate_limit_export"))
LIMIT_SENSITIVE = Depends(_limit_by_user("sensitive", "rate_limit_sensitive"))
PURGE_EXPIRED = Depends(_purge_expired_hourly)


def get_case_service(request: Request, conn: Db, clock: Clock, settings: AppSettings) -> CaseService:
    state = request.app.state
    return CaseService(conn, settings, clock, state.analysis_runner, state.staging)


Cases = Annotated[CaseService, Depends(get_case_service)]


def get_case_queries(conn: Db, clock: Clock) -> CaseQueryService:
    return CaseQueryService(conn, clock)


CaseQueries = Annotated[CaseQueryService, Depends(get_case_queries)]


def get_rule_service(conn: Db, clock: Clock) -> RuleService:
    return RuleService(conn, clock)


def get_user_service(conn: Db, clock: Clock) -> UserService:
    return UserService(conn, clock)


def get_audit_service(conn: Db, clock: Clock) -> AuditService:
    return AuditService(conn, clock)


Rules = Annotated[RuleService, Depends(get_rule_service)]
UserAdmin = Annotated[UserService, Depends(get_user_service)]
AuditLog = Annotated[AuditService, Depends(get_audit_service)]
