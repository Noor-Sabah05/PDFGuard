"""How a web page reaches the API: files served by this app, or one listed dev-server origin."""

import mimetypes

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from backend.app.config import ConfigError, Settings
from backend.app.deps import CSRF_HEADER, UNSAFE_METHODS
from backend.app.middleware import UI_PREFIX


def add_cors(app: FastAPI, settings: Settings) -> None:
    if not settings.cors_origins:
        return
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", *sorted(UNSAFE_METHODS)],
        allow_headers=["Content-Type", CSRF_HEADER],
        expose_headers=["Content-Disposition", "Retry-After", "X-Request-ID"],
    )


def mount_frontend(app: FastAPI, settings: Settings) -> None:
    """Serves settings.frontend_dir at /ui when that directory exists."""
    directory = settings.frontend_dir
    if directory is None or not directory.is_dir():
        return
    public, private = directory.resolve(), settings.data_dir.resolve()
    if private.is_relative_to(public) or public.is_relative_to(private):
        raise ConfigError("The data directory and the served frontend directory must be disjoint")

    # Windows can map .js to text/plain through the registry, which nosniff would then block
    mimetypes.add_type("text/javascript", ".js")
    mimetypes.add_type("text/css", ".css")
    app.mount(UI_PREFIX, StaticFiles(directory=directory, html=True), name="ui")

    @app.get("/", include_in_schema=False)
    def home():
        return RedirectResponse(f"{UI_PREFIX}/")


def document_csrf_header(app: FastAPI) -> None:
    """Adds an Authorize button to /docs so state-changing requests can send the CSRF token."""
    build_schema = app.openapi

    def openapi():
        schema = build_schema()
        schemes = schema.setdefault("components", {}).setdefault("securitySchemes", {})
        schemes["CsrfToken"] = {"type": "apiKey", "in": "header", "name": CSRF_HEADER}
        for path, operations in schema["paths"].items():
            for method, operation in operations.items():
                if method.upper() in UNSAFE_METHODS and path != "/auth/login":
                    operation["security"] = [{"CsrfToken": []}]
        return schema

    app.openapi = openapi
