"""FastAPI application factory.

Run locally (no --reload: the analysis engine uses multiprocessing 'spawn'):
    python -m uvicorn backend.app.main:create_app --factory --port 8000
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.app.api import admin, auth, cases, health, rules
from backend.app.config import Settings
from backend.app.db.connection import connect, init_db
from backend.app.errors import register_error_handlers
from backend.app.log_redaction import install_log_redaction
from backend.app.middleware import MULTIPART_OVERHEAD, BodyLimitMiddleware, RequestContextMiddleware
from backend.app.security.rate_limit import RateLimiter
from backend.app.services.analysis import AnalysisRunner
from backend.app.services.maintenance import MaintenanceService
from backend.app.services.rules import ensure_default_rules
from backend.app.services.staging import StagingArea
from backend.app.util import utcnow
from backend.app.web import add_cors, document_csrf_header, mount_frontend


@asynccontextmanager
async def lifespan(app: FastAPI):
    # recovery assumes a single server process: run uvicorn without --workers
    conn = connect(app.state.settings.db_path)
    try:
        MaintenanceService(conn, app.state.staging, app.state.settings, app.state.clock).run_startup()
    finally:
        conn.close()
    def purge():
        db = connect(app.state.settings.db_path)
        try:
            MaintenanceService(db, app.state.staging, app.state.settings, app.state.clock).purge_expired()
        finally:
            db.close()

    stopped = asyncio.Event()

    async def periodically_purge():
        while not stopped.is_set():
            try:
                await asyncio.wait_for(stopped.wait(), timeout=3600)
            except asyncio.TimeoutError:
                try:
                    await asyncio.to_thread(purge)
                except Exception:
                    logging.getLogger(__name__).exception("Scheduled retention cleanup failed")

    task = asyncio.create_task(periodically_purge())
    try:
        yield
    finally:
        stopped.set()
        await task


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    install_log_redaction()

    app = FastAPI(
        title="PDFGuard",
        lifespan=lifespan,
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
    app.state.rate_limiter = RateLimiter()

    register_error_handlers(app)
    app.add_middleware(
        BodyLimitMiddleware, upload_path="/cases", upload_limit=settings.max_upload_bytes + MULTIPART_OVERHEAD
    )
    add_cors(app, settings)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(cases.router)
    app.include_router(rules.router)
    app.include_router(admin.router)
    mount_frontend(app, settings)
    document_csrf_header(app)
    return app
