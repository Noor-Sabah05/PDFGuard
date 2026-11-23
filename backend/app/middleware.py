"""Per-request context: a server-generated request ID and defensive response headers."""

from __future__ import annotations

import uuid

from starlette.datastructures import MutableHeaders

from backend.app.errors import SECURITY_HEADERS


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
