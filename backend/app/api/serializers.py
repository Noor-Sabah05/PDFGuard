from backend.app.services.views import history_item, result_view

__all__ = ["case_summary", "history_item", "result_view"]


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
