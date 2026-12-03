import json

import pytest

from backend.app.config import ConfigError, Settings
from backend.app.db.connection import transaction
from backend.app.main import create_app
from backend.app.repository.audit import AuditRepository
from backend.app.security.rate_limit import RateLimiter


def test_private_staging_cannot_be_static_root(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    with pytest.raises(ConfigError):
        create_app(Settings(data_dir=tmp_path, frontend_dir=staging))


def test_full_limiter_keeps_existing_window():
    limiter = RateLimiter(max_keys=1)
    assert limiter.hit("existing", 1, 60, 0).allowed
    assert not limiter.hit("new", 1, 1, 2).allowed
    assert not limiter.hit("existing", 1, 60, 3).allowed
    assert limiter.hit("new", 1, 1, 60).allowed


def test_export_window_and_checkpoint(conn, tmp_path, monkeypatch):
    repo = AuditRepository(conn)
    with transaction(conn):
        for n in range(205):
            last = repo.append(ts=n, action="case.export", outcome="success", target_type="case", target_id="fixture")
    events, total = repo.export_events("fixture")
    assert total == 205 and len(events) == 200 and events[-1]["id"] == last["id"]
    path = tmp_path / "head.json"
    path.write_text(json.dumps({"id": last["id"], "hash": last["hash"]}))
    monkeypatch.setenv("PDFGUARD_AUDIT_CHECKPOINT", str(path))
    assert repo.verify_chain()["ok"]
    conn.execute("DROP TRIGGER audit_events_no_delete")
    conn.execute("DELETE FROM audit_events WHERE id = ?", (last["id"],))
    assert not repo.verify_chain()["ok"]
