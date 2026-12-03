from __future__ import annotations

import json
import sqlite3

from backend.app.repository.base import row_to_dict


def _decode(row: sqlite3.Row | None) -> dict | None:
    data = row_to_dict(row)
    if data is not None:
        data["result"] = json.loads(data.pop("result_json"))
    return data


class ResultRepository:
    """Analysis results are immutable evidence (enforced by triggers); a re-run adds a new row."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def add(
        self,
        *,
        case_id: str,
        rule_version: int,
        engine_version: str,
        status: str,
        risk_score: int | None,
        severity: str | None,
        result: dict,
        latency_ms: int | None,
        created_by: str | None,
        now: int,
    ) -> dict:
        """Insert the result and point the case at it (denormalized for list/filter). Call inside a transaction."""
        cur = self.conn.execute(
            """INSERT INTO analysis_results (case_id, rule_version, engine_version, status, risk_score, severity,
                                             result_json, latency_ms, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                case_id,
                rule_version,
                engine_version,
                status,
                risk_score,
                severity,
                json.dumps(result, sort_keys=True, separators=(",", ":")),
                latency_ms,
                created_by,
                now,
            ),
        )
        result_id = cur.lastrowid
        self.conn.execute(
            "UPDATE cases SET latest_result_id = ?, latest_score = ?, latest_severity = ?, updated_at = ? WHERE id = ?",
            (result_id, risk_score, severity, now, case_id),
        )
        return self.get(result_id)

    def get(self, result_id: int) -> dict | None:
        return _decode(self.conn.execute("SELECT * FROM analysis_results WHERE id = ?", (result_id,)).fetchone())

    def get_latest(self, case_id: str) -> dict | None:
        return _decode(
            self.conn.execute(
                "SELECT * FROM analysis_results WHERE case_id = ? ORDER BY id DESC LIMIT 1", (case_id,)
            ).fetchone()
        )

    def summary_page(self, case_id: str, offset: int = 0) -> tuple[list[dict], int]:
        rows = self.conn.execute(
            """SELECT id, status, risk_score, severity, rule_version, engine_version, created_at
               FROM analysis_results WHERE case_id = ? ORDER BY id DESC LIMIT 200 OFFSET ?""",
            (case_id, offset),
        )
        total = self.conn.execute("SELECT count(*) FROM analysis_results WHERE case_id = ?", (case_id,)).fetchone()[0]
        return [dict(row) for row in rows], total

    def list_for_case(self, case_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM analysis_results WHERE case_id = ? ORDER BY id DESC", (case_id,)
        ).fetchall()
        return [_decode(r) for r in rows]
