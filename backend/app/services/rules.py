import sqlite3
from collections.abc import Callable

from backend.app.db.connection import transaction
from backend.app.repository.rules import RuleConfigRepository
from backend.app.util import utcnow
from backend.security_engine.risk_score import RULE_WEIGHTS, THRESHOLDS


def ensure_default_rules(conn: sqlite3.Connection, clock: Callable[[], int] = utcnow) -> None:
    """Seeds rule version 1 from the engine defaults so every result can reference a rule version."""
    repo = RuleConfigRepository(conn)
    if repo.get_current() is not None:
        return
    with transaction(conn):
        if repo.get_current() is None:
            repo.create_version(
                weights=dict(RULE_WEIGHTS),
                thresholds=dict(THRESHOLDS),
                reason="Initial rule set from the security engine",
                created_by=None,
                now=clock(),
            )
