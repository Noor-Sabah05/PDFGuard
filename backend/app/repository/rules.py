from __future__ import annotations

import json
import sqlite3

from backend.app.repository.base import row_to_dict


def _decode(row: sqlite3.Row | None) -> dict | None:
    data = row_to_dict(row)
    if data is not None:
        data["weights"] = json.loads(data.pop("weights_json"))
        data["thresholds"] = json.loads(data.pop("thresholds_json"))
    return data


class RuleConfigRepository:
    """Versioned scoring configuration. A change never edits a row; it appends a new version."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def create_version(self, *, weights: dict, thresholds: dict, reason: str, created_by: str | None, now: int) -> dict:
        cur = self.conn.execute(
            "INSERT INTO rule_config (weights_json, thresholds_json, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
            (json.dumps(weights, sort_keys=True), json.dumps(thresholds, sort_keys=True), reason, created_by, now),
        )
        return self.get(cur.lastrowid)

    def get(self, version: int) -> dict | None:
        return _decode(self.conn.execute("SELECT * FROM rule_config WHERE version = ?", (version,)).fetchone())

    def get_current(self) -> dict | None:
        return _decode(self.conn.execute("SELECT * FROM rule_config ORDER BY version DESC LIMIT 1").fetchone())

    def list_versions(self) -> list[dict]:
        return [_decode(r) for r in self.conn.execute("SELECT * FROM rule_config ORDER BY version DESC")]
