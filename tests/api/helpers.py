import hashlib
from pathlib import Path

from backend.app.repository.audit import AuditRepository
from backend.security_engine.risk_score import RULE_WEIGHTS, THRESHOLDS


class FakeEngine:
    """Stands in for the security engine so tests can run fast and force specific outcomes."""

    def __init__(self, error=None, sha=None, score=0, severity="low", indicators=None):
        self.error = error
        self.sha = sha
        self.score = score
        self.severity = severity
        self.indicators = indicators or []
        self.calls = 0
        self.last_rules = None

    def __call__(self, path, timeout_seconds, memory_limit_mb, rules=None):
        self.calls += 1
        self.last_rules = rules
        if self.error:
            raise self.error
        weights = rules["weights"] if rules else dict(RULE_WEIGHTS)
        thresholds = rules["thresholds"] if rules else dict(THRESHOLDS)
        digest = self.sha or hashlib.sha256(Path(path).read_bytes()).hexdigest()
        return {
            "status": "completed",
            "sha256": digest,
            "metadata": {"status": "completed", "encrypted": False, "pages": 1, "author": "", "title": ""},
            "indicators": self.indicators,
            "objects_inspected": 3,
            "risk": {
                "risk_score": self.score,
                "severity": self.severity,
                "reasons": [],
                "engine_version": "1.0",
                "thresholds": dict(thresholds),
                "rule_weights": dict(weights),
            },
            "explanation": "No configured suspicious indicators detected."
            if not self.indicators
            else "Configured suspicious structures detected; review listed evidence.",
            "recommended_action": "Escalate for manual review." if self.severity == "high" else "No rule hit.",
        }


def post_pdf(session, csrf, data, filename="a.pdf"):
    return session.post("/cases", files={"file": (filename, data, "application/pdf")}, headers={"X-CSRF-Token": csrf})


def staged_files(settings):
    return sorted(path.name for path in settings.staging_dir.iterdir())


def case_rows(conn):
    return [dict(row) for row in conn.execute("SELECT * FROM cases")]


def audit_events(conn, action):
    return [e for e in AuditRepository(conn).list(limit=200)[0] if e["action"] == action]
