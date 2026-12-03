"""SQLite connection handling with explicit transactions."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from backend.app.config import REPO_ROOT, Settings

SCHEMA_VERSION = 1
_SCHEMA_FILE = Path(__file__).with_name("schema.sql")


class DatabaseError(Exception):
    pass


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    """BEGIN IMMEDIATE ... COMMIT, rolling back on any exception. Not re-entrant."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def init_db(settings: Settings) -> None:
    """Create data/staging directories and apply the schema. Safe to call on every startup."""
    settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix" and settings.data_dir == REPO_ROOT / "data":
        settings.data_dir.chmod(0o700)
    settings.staging_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        settings.staging_dir.chmod(0o700)
        settings.db_path.touch(mode=0o600, exist_ok=True)
        settings.db_path.chmod(0o600)
    conn = connect(settings.db_path)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise DatabaseError("Database was created by a newer version of the application")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(_SCHEMA_FILE.read_text(encoding="utf-8"))
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    finally:
        conn.close()
