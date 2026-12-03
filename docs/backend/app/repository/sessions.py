from __future__ import annotations

import sqlite3

from backend.app.repository.base import row_to_dict


class SessionRepository:
    """Sessions are keyed by the SHA-256 of the cookie token; the raw token is never stored."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def create(self, *, token_hash: str, user_id: str, csrf_token: str, now: int, expires_at: int) -> None:
        self.conn.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            (token_hash, user_id, csrf_token, now, now, expires_at),
        )

    def get(self, token_hash: str) -> dict | None:
        return row_to_dict(self.conn.execute("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)).fetchone())

    def touch(self, token_hash: str, now: int) -> None:
        self.conn.execute("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", (now, token_hash))

    def delete(self, token_hash: str) -> None:
        self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_for_user(self, user_id: str) -> int:
        return self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,)).rowcount

    def delete_expired(self, now: int, idle_seconds: int) -> int:
        """Remove sessions past their absolute expiry or idle for longer than idle_seconds."""
        return self.conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at <= ?", (now, now - idle_seconds)
        ).rowcount
