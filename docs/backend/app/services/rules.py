import sqlite3
from collections.abc import Callable

from backend.app.db.connection import transaction
from backend.app.errors import AppError, ErrorCode
from backend.app.repository.rules import RuleConfigRepository
from backend.app.repository.users import UserRepository
from backend.app.services.audit import AuditAction, AuditService
from backend.app.util import utcnow
from backend.security_engine.risk_score import RULE_WEIGHTS, THRESHOLDS

EDITABLE_RULES = tuple(RULE_WEIGHTS)
THRESHOLD_NAMES = ("medium", "high")
MAX_WEIGHT = 100


def ensure_default_rules(conn: sqlite3.Connection, clock: Callable[[], int] = utcnow) -> None:
    """Append new engine defaults once, retaining old versions and local customizations."""
    repo = RuleConfigRepository(conn)
    with transaction(conn):
        current = repo.get_current()
        if current is None:
            repo.create_version(
                weights=dict(RULE_WEIGHTS), thresholds=dict(THRESHOLDS),
                reason="Initial rule set from the security engine", created_by=None, now=clock(),
            )
            return
        additions = {k: v for k, v in RULE_WEIGHTS.items() if k not in current["weights"]}
        if additions:
            reason = "Added engine rules: " + ", ".join(sorted(additions))
            created = repo.create_version(
                weights={**current["weights"], **additions}, thresholds=current["thresholds"],
                reason=reason, created_by=None, now=clock(),
            )
            AuditService(conn, clock).record(
                AuditAction.RULES_CHANGE, "success", target_type="rules", target_id=str(created["version"]),
                detail={"from_version": current["version"], "to_version": created["version"],
                        "changes": rule_changes(current, created["weights"], created["thresholds"]), "reason": reason},
            )


def rule_issues(current: dict, weights: dict | None, thresholds: dict | None) -> tuple[list[dict], dict, dict]:
    """Validates a requested change against the current version. Returns (issues, new_weights, new_thresholds)."""
    issues = []
    new_weights, new_thresholds = dict(current["weights"]), dict(current["thresholds"])
    for name, value in (weights or {}).items():
        if name not in EDITABLE_RULES:
            issues.append({"field": f"weights.{name}", "issue": "unknown_rule"})
        elif not 0 <= value <= MAX_WEIGHT:
            issues.append({"field": f"weights.{name}", "issue": "out_of_range"})
        else:
            new_weights[name] = value
    for name, value in (thresholds or {}).items():
        if name not in THRESHOLD_NAMES:
            issues.append({"field": f"thresholds.{name}", "issue": "unknown_threshold"})
        else:
            new_thresholds[name] = value
    if not weights and not thresholds:
        issues.append({"field": "change", "issue": "empty"})
    if not issues:
        if not 0 < new_thresholds["medium"] < new_thresholds["high"] <= MAX_WEIGHT:
            issues.append({"field": "thresholds", "issue": "invalid_order"})
        elif new_weights == current["weights"] and new_thresholds == current["thresholds"]:
            issues.append({"field": "change", "issue": "no_change"})
    return issues, new_weights, new_thresholds


def rule_changes(current: dict, new_weights: dict, new_thresholds: dict) -> list[dict]:
    changes = [
        {"rule": name, "old": current["weights"].get(name), "new": value}
        for name, value in new_weights.items()
        if current["weights"].get(name) != value
    ]
    changes += [
        {"rule": f"thresholds.{name}", "old": current["thresholds"].get(name), "new": value}
        for name, value in new_thresholds.items()
        if current["thresholds"].get(name) != value
    ]
    return changes


class RuleService:
    def __init__(self, conn: sqlite3.Connection, clock: Callable[[], int] = utcnow):
        self.conn = conn
        self.clock = clock
        self.rules = RuleConfigRepository(conn)
        self.users = UserRepository(conn)
        self.audit = AuditService(conn, clock)

    def current(self) -> dict:
        return self.rules.get_current()

    def versions(self) -> list[dict]:
        return self.rules.list_versions()

    def author_names(self, versions: list[dict]) -> dict[str, str]:
        names = {}
        for version in versions:
            author = version["created_by"]
            if author and author not in names:
                user = self.users.get_by_id(author)
                names[author] = user["username"] if user else "unknown"
        return names

    def change_rules(
        self,
        *,
        actor: dict,
        weights: dict | None,
        thresholds: dict | None,
        reason: str,
        base_version: int | None,
        confirmed: bool,
        request_id: str | None = None,
        source_ip: str | None = None,
    ) -> dict:
        current = self.rules.get_current()
        issues, new_weights, new_thresholds = rule_issues(current, weights, thresholds)
        if issues:
            raise AppError(ErrorCode.VALIDATION_ERROR, details=issues)
        if base_version is not None and base_version != current["version"]:
            raise AppError(ErrorCode.CONFLICT)
        if not confirmed:
            raise AppError(ErrorCode.CONFIRMATION_REQUIRED)

        with transaction(self.conn):
            if self.rules.get_current()["version"] != current["version"]:
                raise AppError(ErrorCode.CONFLICT)
            created = self.rules.create_version(
                weights=new_weights,
                thresholds=new_thresholds,
                reason=reason,
                created_by=actor["id"],
                now=self.clock(),
            )
            self.audit.record(
                AuditAction.RULES_CHANGE,
                "success",
                actor=actor,
                target_type="rules",
                target_id=str(created["version"]),
                request_id=request_id,
                source_ip=source_ip,
                detail={
                    "from_version": current["version"],
                    "to_version": created["version"],
                    "changes": rule_changes(current, new_weights, new_thresholds),
                    "reason": reason,
                },
            )
        return created
