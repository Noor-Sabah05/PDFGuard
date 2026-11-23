"""FastAPI application factory.

Run locally (no --reload: the analysis engine uses multiprocessing 'spawn'):
    python -m uvicorn backend.app.main:create_app --factory --port 8000
"""

from __future__ import annotations

import logging

from fastapi import FastAPI

from backend.app.api import auth, cases, health
from backend.app.config import Settings
from backend.app.db.connection import connect, init_db
from backend.app.errors import register_error_handlers
from backend.app.middleware import MULTIPART_OVERHEAD, BodyLimitMiddleware, RequestContextMiddleware
from backend.app.services.analysis import AnalysisRunner
from backend.app.services.rules import ensure_default_rules
from backend.app.services.staging import StagingArea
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
    conn = connect(settings.db_path)
    try:
        ensure_default_rules(conn)
    finally:
        conn.close()
    app.state.staging = StagingArea(settings.staging_dir)
    app.state.analysis_runner = AnalysisRunner(settings)

    register_error_handlers(app)
    app.add_middleware(
        BodyLimitMiddleware, upload_path="/cases", upload_limit=settings.max_upload_bytes + MULTIPART_OVERHEAD
    )
    app.add_middleware(RequestContextMiddleware)
    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(cases.router)
    return app
