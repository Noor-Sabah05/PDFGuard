"""Stable API error codes and handlers that keep internal details out of responses."""

from __future__ import annotations

import logging
from enum import StrEnum

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("pdfguard.errors")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}


class ErrorCode(StrEnum):
    BAD_REQUEST = "BAD_REQUEST"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    AUTH_REQUIRED = "AUTH_REQUIRED"
    AUTH_INVALID_CREDENTIALS = "AUTH_INVALID_CREDENTIALS"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    CSRF_FAILED = "CSRF_FAILED"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    CONFLICT = "CONFLICT"
    CONFIRMATION_REQUIRED = "CONFIRMATION_REQUIRED"
    UPLOAD_TOO_LARGE = "UPLOAD_TOO_LARGE"
    UPLOAD_INVALID_TYPE = "UPLOAD_INVALID_TYPE"
    UPLOAD_INVALID_PDF = "UPLOAD_INVALID_PDF"
    ANALYSIS_REJECTED = "ANALYSIS_REJECTED"
    ANALYSIS_UNAVAILABLE = "ANALYSIS_UNAVAILABLE"
    RATE_LIMITED = "RATE_LIMITED"
    INTERNAL_ERROR = "INTERNAL_ERROR"


CATALOG: dict[ErrorCode, tuple[int, str]] = {
    ErrorCode.BAD_REQUEST: (400, "The request could not be processed."),
    ErrorCode.VALIDATION_ERROR: (422, "The request contains invalid or missing fields."),
    ErrorCode.AUTH_REQUIRED: (401, "Authentication is required."),
    ErrorCode.AUTH_INVALID_CREDENTIALS: (401, "Invalid username or password."),
    ErrorCode.SESSION_EXPIRED: (401, "Your session has expired. Please sign in again."),
    ErrorCode.CSRF_FAILED: (403, "The request could not be verified."),
    ErrorCode.FORBIDDEN: (403, "You do not have permission to perform this action."),
    ErrorCode.NOT_FOUND: (404, "The requested resource was not found."),
    ErrorCode.METHOD_NOT_ALLOWED: (405, "This method is not allowed for the resource."),
    ErrorCode.CONFLICT: (409, "The request conflicts with the current state."),
    ErrorCode.CONFIRMATION_REQUIRED: (428, "This action requires explicit confirmation."),
    ErrorCode.UPLOAD_TOO_LARGE: (413, "The request or uploaded file exceeds the size limit."),
    ErrorCode.UPLOAD_INVALID_TYPE: (415, "Only PDF files are accepted."),
    ErrorCode.UPLOAD_INVALID_PDF: (422, "The uploaded file is not a valid PDF."),
    ErrorCode.ANALYSIS_REJECTED: (422, "The file could not be analyzed and was rejected."),
    ErrorCode.ANALYSIS_UNAVAILABLE: (503, "Analysis is temporarily unavailable. Please retry."),
    ErrorCode.RATE_LIMITED: (429, "Too many requests. Please retry later."),
    ErrorCode.INTERNAL_ERROR: (500, "An internal error occurred."),
}

_HTTP_STATUS_TO_CODE = {
    400: ErrorCode.BAD_REQUEST,
    401: ErrorCode.AUTH_REQUIRED,
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.NOT_FOUND,
    405: ErrorCode.METHOD_NOT_ALLOWED,
    413: ErrorCode.UPLOAD_TOO_LARGE,
    429: ErrorCode.RATE_LIMITED,
}


class AppError(Exception):
    """Raise this from services/routers; the handler renders it safely."""

    def __init__(self, code: ErrorCode, *, headers: dict[str, str] | None = None, details: list | None = None):
        super().__init__(code.value)
        self.code = code
        self.headers = headers or {}
        self.details = details


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def error_response(
    request: Request,
    code: ErrorCode,
    *,
    status: int | None = None,
    headers: dict[str, str] | None = None,
    details: list | None = None,
) -> JSONResponse:
    http_status, message = CATALOG[code]
    body: dict = {"code": code.value, "message": message, "request_id": _request_id(request)}
    if details:
        body["details"] = details
    response = JSONResponse({"error": body}, status_code=status or http_status)
    # 500 responses bypass the middleware, so the headers are set here too
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    response.headers["X-Request-ID"] = _request_id(request)
    for name, value in (headers or {}).items():
        response.headers[name] = value
    return response


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError):
        return error_response(request, exc.code, headers=exc.headers, details=exc.details)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        # field names and error types only, never submitted values
        details = [
            {
                "field": ".".join(str(p) for p in err.get("loc", ()) if p not in ("body", "query", "path")),
                "issue": str(err.get("type", "invalid")),
            }
            for err in exc.errors()
        ]
        return error_response(request, ErrorCode.VALIDATION_ERROR, details=details)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        code = _HTTP_STATUS_TO_CODE.get(exc.status_code, ErrorCode.BAD_REQUEST)
        return error_response(
            request,
            code,
            status=exc.status_code if code is ErrorCode.BAD_REQUEST else None,
            headers=dict(exc.headers or {}),
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.error("unhandled error request_id=%s", _request_id(request), exc_info=exc)
        return error_response(request, ErrorCode.INTERNAL_ERROR)
