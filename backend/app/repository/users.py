from __future__ import annotations

import sqlite3

from backend.app.repository.base import DuplicateError, row_to_dict
from backend.app.util import new_id


class UserRepository:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def create(self, *, username: str, password_hash: str, role: str, now: int) -> dict:
        user_id = new_id()
        try:
            self.conn.execute(
                "INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, username, password_hash, role, now, now),
            )
        except sqlite3.IntegrityError as exc:
            if "UNIQUE" in str(exc):
                raise DuplicateError("username already exists") from None
            raise
        return self.get_by_id(user_id)

    def get_by_id(self, user_id: str) -> dict | None:
        return row_to_dict(self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())

    def get_by_username(self, username: str) -> dict | None:
        return row_to_dict(self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone())

    def list_all(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM users ORDER BY created_at, username")]

    def count_active_admins(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1").fetchone()[0]

    def set_role(self, user_id: str, role: str, now: int) -> None:
        self.conn.execute("UPDATE users SET role = ?, updated_at = ? WHERE id = ?", (role, now, user_id))

    def set_active(self, user_id: str, active: bool, now: int) -> None:
        self.conn.execute(
            "UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?", (1 if active else 0, now, user_id)
        )

    def set_password_hash(self, user_id: str, password_hash: str, now: int) -> None:
        self.conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", (password_hash, now, user_id)
        )

    def register_failed_login(self, user_id: str, now: int, max_failures: int, lockout_seconds: int) -> dict | None:
        """Atomically count a failure; on reaching max_failures lock the account and restart the counter."""
        self.conn.execute(
            """UPDATE users SET
                 failed_attempts = CASE WHEN failed_attempts + 1 >= ? THEN 0 ELSE failed_attempts + 1 END,
                 locked_until    = CASE WHEN failed_attempts + 1 >= ? THEN ? ELSE locked_until END,
                 updated_at      = ?
               WHERE id = ?""",
            (max_failures, max_failures, now + lockout_seconds, now, user_id),
        )
        return self.get_by_id(user_id)

    def clear_lockout(self, user_id: str, now: int) -> None:
        self.conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = 0, updated_at = ? WHERE id = ?", (now, user_id)
        )

    def register_successful_login(self, user_id: str, now: int) -> None:
        self.conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = 0, last_login_at = ?, updated_at = ? WHERE id = ?",
            (now, now, user_id),
        )
