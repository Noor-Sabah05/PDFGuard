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


def require_permission(permission: Permission) -> Callable[..., AuthContext]:
    def dependency(request: Request, context: CurrentUser, conn: Db, clock: Clock) -> AuthContext:
        if not has_permission(context.user["role"], permission):
            AuditService(conn, clock).record(
                AuditAction.AUTHZ_DENIED,
                "denied",
                actor=context.user,
                detail={"permission": str(permission), "method": request.method, "path": request.url.path},
                **request_meta(request),
            )
            raise AppError(ErrorCode.FORBIDDEN)
        return context

    return dependency
