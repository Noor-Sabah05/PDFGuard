"""Client-safe representations of stored records: no internal ids, paths or owner details."""


def result_view(result: dict | None) -> dict | None:
    """Evidence-based view of one analysis. Text fields (e.g. PDF title) are data: clients must escape them."""
    if result is None:
        return None
    data = result["result"]
    risk = data.get("risk") or {}
    return {
        "id": result["id"],
        "status": result["status"],
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "explanation": data.get("explanation"),
        "recommended_action": data.get("recommended_action"),
        "reason_code": data.get("reason"),
        "reasons": risk.get("reasons", []),
        "indicators": data.get("indicators", []),
        "metadata": data.get("metadata"),
        "rule_version": result["rule_version"],
        "engine_version": result["engine_version"],
        "thresholds": risk.get("thresholds"),
        "latency_ms": result["latency_ms"],
        "created_at": result["created_at"],
    }


def history_item(result: dict) -> dict:
    return {
        "id": result["id"],
        "status": result["status"],
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "rule_version": result["rule_version"],
        "engine_version": result["engine_version"],
        "created_at": result["created_at"],
    }
