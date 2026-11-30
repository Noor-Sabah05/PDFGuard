"""Shared repository helpers."""

from __future__ import annotations

import sqlite3


class DuplicateError(Exception):
    """A UNIQUE constraint was violated."""


def row_to_dict(row: sqlite3.Row | None) -> dict | None:
    return dict(row) if row is not None else None


def escape_like(text: str) -> str:
    """Escape LIKE wildcards so user search text is matched literally (use with ESCAPE '\\')."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
