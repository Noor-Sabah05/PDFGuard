from backend.app.services.views import history_item, result_view

__all__ = ["admin_user_view", "case_summary", "history_item", "result_view", "rule_view"]


def case_summary(case: dict) -> dict:
    return {
        "id": case["id"],
        "filename": case["original_filename"],
        "sha256": case["sha256"],
        "size_bytes": case["size_bytes"],
        "status": case["status"],
        "risk_score": case["latest_score"],
        "severity": case["latest_severity"],
        "created_at": case["created_at"],
        "updated_at": case["updated_at"],
    }


def admin_user_view(user: dict, now: int) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "is_active": bool(user["is_active"]),
        "locked": user["locked_until"] > now,
        "failed_attempts": user["failed_attempts"],
        "created_at": user["created_at"],
        "last_login_at": user["last_login_at"],
    }


def rule_view(rule: dict, authors: dict[str, str]) -> dict:
    return {
        "version": rule["version"],
        "weights": rule["weights"],
        "thresholds": rule["thresholds"],
        "reason": rule["reason"],
        "changed_by": authors.get(rule["created_by"], "unknown") if rule["created_by"] else "system",
        "created_at": rule["created_at"],
    }
