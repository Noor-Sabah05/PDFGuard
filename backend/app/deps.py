"""FastAPI dependencies shared by routers."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator

from fastapi import Request

from backend.app.db.connection import connect


def get_db(request: Request) -> Iterator[sqlite3.Connection]:
    """One short-lived connection per request, always closed."""
    conn = connect(request.app.state.settings.db_path)
    try:
        yield conn
    finally:
        conn.close()
