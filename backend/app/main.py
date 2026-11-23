"""FastAPI application factory.

Run locally (no --reload: the analysis engine uses multiprocessing 'spawn'):
    python -m uvicorn backend.app.main:create_app --factory --port 8000
"""

from __future__ import annotations

import logging

from fastapi import FastAPI

from backend.app.api import auth, health
from backend.app.config import Settings
from backend.app.db.connection import init_db
from backend.app.errors import register_error_handlers
from backend.app.middleware import RequestContextMiddleware
from backend.app.util import utcnow


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    app = FastAPI(
        title="PDFGuard",
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    app.state.settings = settings
    app.state.clock = utcnow
    init_db(settings)

    register_error_handlers(app)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(health.router)
    app.include_router(auth.router)
    return app
