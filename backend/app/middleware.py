"""Per-request context: a server-generated request ID and defensive response headers."""

from __future__ import annotations

import uuid

from fastapi import HTTPException, Request
from starlette.datastructures import Headers, MutableHeaders

from backend.app.errors import SECURITY_HEADERS, ErrorCode, error_response

DEFAULT_BODY_LIMIT = 64 * 1024
MULTIPART_OVERHEAD = 64 * 1024


class BodyLimitMiddleware:
    """Rejects oversized bodies from the Content-Length header, and while streaming when it is absent or wrong."""

    def __init__(self, app, *, upload_path: str, upload_limit: int, default_limit: int = DEFAULT_BODY_LIMIT):
        self.app = app
        self.upload_path = upload_path
        self.upload_limit = upload_limit
        self.default_limit = default_limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        is_upload = scope["method"] == "POST" and scope["path"] == self.upload_path
        limit = self.upload_limit if is_upload else self.default_limit
        declared = Headers(scope=scope).get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            await error_response(Request(scope, receive), ErrorCode.UPLOAD_TOO_LARGE)(scope, receive, send)
            return

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise HTTPException(status_code=413)
            return message

        await self.app(scope, limited_receive, send)


class RequestContextMiddleware:
    """Pure ASGI middleware (not BaseHTTPMiddleware) so request.state is visible to error handlers."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)
