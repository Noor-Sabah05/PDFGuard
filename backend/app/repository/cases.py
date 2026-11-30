from __future__ import annotations

import sqlite3

from backend.app.repository.base import DuplicateError, escape_like, row_to_dict
from backend.app.util import new_id

MAX_PAGE_SIZE = 200
CASE_STATUSES = ("queued", "processing", "completed", "encrypted", "rejected", "failed")
SEVERITIES = ("low", "medium", "high")


class CaseRepository:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def create(
        self,
        *,
        owner_id: str,
        original_filename: str,
        sha256: str,
        size_bytes: int,
        status: str,
        staged_name: str | None,
        staged_expires_at: int | None,
        now: int,
    ) -> dict:
        case_id = new_id()
        try:
            self.conn.execute(
                """INSERT INTO cases (id, owner_id, original_filename, sha256, size_bytes, status,
                                      staged_name, staged_expires_at, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    case_id,
                    owner_id,
                    original_filename,
                    sha256,
                    size_bytes,
                    status,
                    staged_name,
                    staged_expires_at,
                    now,
                    now,
                ),
            )
        except sqlite3.IntegrityError as exc:
            if "UNIQUE" in str(exc):
                raise DuplicateError("case already exists for this owner and file") from None
            raise
        return self.get(case_id)

    def get(self, case_id: str, include_deleted: bool = False) -> dict | None:
        sql = "SELECT * FROM cases WHERE id = ?" + ("" if include_deleted else " AND deleted_at IS NULL")
        return row_to_dict(self.conn.execute(sql, (case_id,)).fetchone())

    def find_by_owner_and_sha(self, owner_id: str, sha256: str) -> dict | None:
        return row_to_dict(
            self.conn.execute(
                "SELECT * FROM cases WHERE owner_id = ? AND sha256 = ? AND deleted_at IS NULL", (owner_id, sha256)
            ).fetchone()
        )

    def list(
        self,
        *,
        owner_id: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict], int]:
        """Return (page of cases newest first, total matching). All filters are bound parameters."""
        limit = max(1, min(int(limit), MAX_PAGE_SIZE))
        offset = max(0, int(offset))
        where, params = ["deleted_at IS NULL"], []
        if owner_id is not None:
            where.append("owner_id = ?")
            params.append(owner_id)
        if status is not None:
            where.append("status = ?")
            params.append(status)
        if severity is not None:
            where.append("latest_severity = ?")
            params.append(severity)
        if search:
            like = f"%{escape_like(search)}%"
            where.append("(original_filename LIKE ? ESCAPE '\\' OR sha256 LIKE ? ESCAPE '\\')")
            params.extend([like, like])
        clause = " AND ".join(where)
        total = self.conn.execute(f"SELECT COUNT(*) FROM cases WHERE {clause}", params).fetchone()[0]
        rows = self.conn.execute(
            f"SELECT * FROM cases WHERE {clause} ORDER BY created_at DESC, id LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return [dict(r) for r in rows], total

    def update_status(self, case_id: str, status: str, now: int) -> None:
        self.conn.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (status, now, case_id))

    def clear_staged(self, case_id: str, now: int) -> None:
        self.conn.execute(
            "UPDATE cases SET staged_name = NULL, staged_expires_at = NULL, updated_at = ? WHERE id = ?", (now, case_id)
        )

    def soft_delete(self, case_id: str, now: int) -> None:
        self.conn.execute("UPDATE cases SET deleted_at = ?, updated_at = ? WHERE id = ?", (now, now, case_id))

    def expired_staged(self, now: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM cases WHERE staged_name IS NOT NULL AND staged_expires_at IS NOT NULL AND staged_expires_at <= ?",
            (now,),
        ).fetchall()
        return [dict(r) for r in rows]

    def begin_processing(self, case_id: str, now: int) -> bool:
        """Atomically claims a case for analysis; False if deleted, already processing or without a stored file."""
        cursor = self.conn.execute(
            "UPDATE cases SET status = 'processing', updated_at = ? "
            "WHERE id = ? AND deleted_at IS NULL AND status != 'processing' AND staged_name IS NOT NULL",
            (now, case_id),
        )
        return cursor.rowcount == 1

    def release_staged(self, case_id: str, now: int) -> bool:
        """Forgets the stored file unless an analysis holds the case, in which case it returns False."""
        cursor = self.conn.execute(
            "UPDATE cases SET staged_name = NULL, staged_expires_at = NULL, updated_at = ? "
            "WHERE id = ? AND status != 'processing' AND staged_name IS NOT NULL",
            (now, case_id),
        )
        return cursor.rowcount == 1

    def counts(self, owner_id: str | None = None) -> dict:
        clause, params = "deleted_at IS NULL", []
        if owner_id is not None:
            clause += " AND owner_id = ?"
            params.append(owner_id)
        by_status = dict.fromkeys(CASE_STATUSES, 0)
        by_severity = dict.fromkeys(SEVERITIES, 0)
        for row in self.conn.execute(f"SELECT status, COUNT(*) AS n FROM cases WHERE {clause} GROUP BY status", params):
            by_status[row["status"]] = row["n"]
        severity_sql = f"SELECT latest_severity, COUNT(*) AS n FROM cases WHERE {clause} AND latest_severity IS NOT NULL GROUP BY latest_severity"
        for row in self.conn.execute(severity_sql, params):
            by_severity[row["latest_severity"]] = row["n"]
        return {"total": sum(by_status.values()), "by_status": by_status, "by_severity": by_severity}

    def list_in_flight(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM cases WHERE status IN ('queued', 'processing') AND deleted_at IS NULL"
        ).fetchall()
        return [dict(r) for r in rows]

    def staged_references(self) -> list[tuple[str, str]]:
        rows = self.conn.execute("SELECT id, staged_name FROM cases WHERE staged_name IS NOT NULL").fetchall()
        return [(r["id"], r["staged_name"]) for r in rows]
