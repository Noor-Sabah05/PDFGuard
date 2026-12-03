from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
import sqlite3

from backend.app.repository.base import row_to_dict

GENESIS_HASH = "0" * 64
MAX_DETAIL_BYTES = 8192
OUTCOMES = ("success", "denied", "failure")
MAX_PAGE_SIZE = 200


def _canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_hash(prev_hash: str, fields: dict) -> str:
    return hashlib.sha256(f"{prev_hash}|{_canonical(fields)}".encode("ascii")).hexdigest()


def _hashed_fields(row: dict | sqlite3.Row) -> dict:
    return {
        "ts": row["ts"],
        "actor_id": row["actor_id"],
        "actor_username": row["actor_username"],
        "actor_role": row["actor_role"],
        "action": row["action"],
        "target_type": row["target_type"],
        "target_id": row["target_id"],
        "outcome": row["outcome"],
        "request_id": row["request_id"],
        "source_ip": row["source_ip"],
        "detail": json.loads(row["detail_json"]),
    }


class AuditRepository:
    """Append-only hash-chained audit trail; verify_chain() detects edits made outside the triggers."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def append(
        self,
        *,
        ts: int,
        action: str,
        outcome: str,
        actor_id: str | None = None,
        actor_username: str | None = None,
        actor_role: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        request_id: str | None = None,
        source_ip: str | None = None,
        detail: dict | None = None,
    ) -> dict:
        # reading the previous hash and inserting must be atomic
        if not self.conn.in_transaction:
            raise RuntimeError("audit events must be appended inside a transaction")
        if outcome not in OUTCOMES:
            raise ValueError("invalid audit outcome")
        detail_json = _canonical(detail or {})
        if len(detail_json.encode("utf-8")) > MAX_DETAIL_BYTES:
            raise ValueError("audit detail too large")

        last = self.conn.execute("SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = last["hash"] if last else GENESIS_HASH
        row = {
            "ts": ts,
            "actor_id": actor_id,
            "actor_username": actor_username,
            "actor_role": actor_role,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "outcome": outcome,
            "request_id": request_id,
            "source_ip": source_ip,
            "detail_json": detail_json,
        }
        digest = compute_hash(prev_hash, _hashed_fields(row))
        cur = self.conn.execute(
            """INSERT INTO audit_events (ts, actor_id, actor_username, actor_role, action, target_type, target_id,
                                         outcome, request_id, source_ip, detail_json, prev_hash, hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                ts,
                actor_id,
                actor_username,
                actor_role,
                action,
                target_type,
                target_id,
                outcome,
                request_id,
                source_ip,
                detail_json,
                prev_hash,
                digest,
            ),
        )
        return self.get(cur.lastrowid)

    def get(self, event_id: int) -> dict | None:
        return row_to_dict(self.conn.execute("SELECT * FROM audit_events WHERE id = ?", (event_id,)).fetchone())

    def list(
        self,
        *,
        actor_id: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        since: int | None = None,
        until: int | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict], int]:
        limit = max(1, min(int(limit), MAX_PAGE_SIZE))
        offset = max(0, int(offset))
        where, params = [], []
        for column, value in (("actor_id", actor_id), ("action", action), ("outcome", outcome)):
            if value is not None:
                where.append(f"{column} = ?")
                params.append(value)
        if since is not None:
            where.append("ts >= ?")
            params.append(since)
        if until is not None:
            where.append("ts <= ?")
            params.append(until)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        total = self.conn.execute(f"SELECT COUNT(*) FROM audit_events {clause}", params).fetchone()[0]
        rows = self.conn.execute(
            f"SELECT * FROM audit_events {clause} ORDER BY id DESC LIMIT ? OFFSET ?", [*params, limit, offset]
        ).fetchall()
        return [dict(r) for r in rows], total

    def list_for_target(self, target_type: str, target_id: str, limit: int = MAX_PAGE_SIZE) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM audit_events WHERE target_type = ? AND target_id = ? ORDER BY id LIMIT ?",
            (target_type, target_id, max(1, min(int(limit), MAX_PAGE_SIZE))),
        ).fetchall()
        return [dict(row) for row in rows]

    def export_events(self, case_id: str) -> tuple[list[dict], int]:
        where = "target_type = 'case' AND target_id = ? AND action GLOB 'case.*'"
        total = self.conn.execute(f"SELECT count(*) FROM audit_events WHERE {where}", (case_id,)).fetchone()[0]
        rows = self.conn.execute(
            f"SELECT * FROM audit_events WHERE {where} ORDER BY id DESC LIMIT ?", (case_id, MAX_PAGE_SIZE)
        ).fetchall()
        return [dict(row) for row in reversed(rows)], total

    def verify_chain(self) -> dict:
        """Recompute every hash in order. Returns {'ok', 'checked', 'first_bad_id'}."""
        anchor = os.environ.get("PDFGUARD_AUDIT_CHECKPOINT")
        if anchor:
            # The service account should have only read access to this external file.
            try:
                with Path(anchor).open("rb") as stream:
                    raw = stream.read(257)
                if len(raw) > 256:
                    raise ValueError("oversized checkpoint")
                entry = json.loads(raw)
                event_id, digest = entry["id"], entry["hash"]
                if type(event_id) is not int or not 1 <= event_id < 2**63 or not re.fullmatch("[0-9a-f]{64}", digest):
                    raise ValueError("invalid checkpoint")
                row = self.conn.execute("SELECT hash FROM audit_events WHERE id = ?", (event_id,)).fetchone()
                if row is None or row["hash"] != digest:
                    return {"ok": False, "checked": 0, "first_bad_id": event_id}
            except (OSError, ValueError, KeyError, TypeError):
                return {"ok": False, "checked": 0, "first_bad_id": None, "reason": "checkpoint_unavailable"}
        expected_prev, checked = GENESIS_HASH, 0
        for row in self.conn.execute("SELECT * FROM audit_events ORDER BY id"):
            if row["prev_hash"] != expected_prev or row["hash"] != compute_hash(expected_prev, _hashed_fields(row)):
                return {"ok": False, "checked": checked, "first_bad_id": row["id"]}
            expected_prev, checked = row["hash"], checked + 1
        return {"ok": True, "checked": checked, "first_bad_id": None}
