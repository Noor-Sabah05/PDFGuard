import hashlib
import json
import re

import pytest

from backend.app.config import Settings
from backend.app.repository.audit import AuditRepository
from backend.app.services.analysis import AnalysisRunner
from backend.app.services.cases import clean_filename
from backend.app.services.staging import StagingArea
from backend.security_engine.risk_score import RULE_WEIGHTS, THRESHOLDS
from backend.security_engine.safe_parser import SafeParserError
from backend.security_engine.validation import PDFValidationError
from tests.api.helpers import FakeEngine, audit_events, case_rows, post_pdf, staged_files
from tests.api.pdf_factory import build_pdf

SMALL_LIMIT = 50_000


@pytest.fixture
def settings(tmp_path):
    return Settings(data_dir=tmp_path / "data", max_upload_bytes=SMALL_LIMIT)


@pytest.fixture
def analyst(make_user, login):
    make_user("alice", "analyst")
    return login("alice")


@pytest.mark.parametrize(
    ("kind", "severity", "indicators"),
    [
        ("benign", "low", []),
        ("attachment", "low", ["/EmbeddedFile"]),
        ("javascript", "high", ["/JavaScript", "/JS", "/OpenAction"]),
        ("launch", "high", ["/Launch", "/OpenAction"]),
    ],
)
def test_real_engine_scores_each_fixture(analyst, kind, severity, indicators):
    session, csrf = analyst
    response = post_pdf(session, csrf, build_pdf(kind))
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["case"]["status"] == "completed" and body["case"]["severity"] == severity
    found = sorted({item["indicator"] for item in body["result"]["indicators"]})
    assert found == sorted(indicators)
    assert body["result"]["explanation"] and body["result"]["recommended_action"]


@pytest.mark.parametrize("kind, score, guidance", [
    ("attachment", 20, "Review the listed findings"),
    ("benign", 0, "Follow standard precautions"),
])
def test_low_risk_guidance_matches_evidence_in_case_and_export(analyst, kind, score, guidance):
    session, csrf = analyst
    body = post_pdf(session, csrf, build_pdf(kind)).json()
    report = session.get(f"/cases/{body['case']['id']}/export").json()
    for result in (body["result"], report["analysis"]):
        assert result["severity"] == "low" and result["risk_score"] == score
        assert bool(result["indicators"]) == (kind == "attachment")
        assert guidance in result["recommended_action"]


def test_indicator_evidence_and_score_reasons_are_explained(analyst):
    session, csrf = analyst
    result = post_pdf(session, csrf, build_pdf("javascript")).json()["result"]
    assert result["risk_score"] == 70 and result["thresholds"] == {"medium": 30, "high": 70}
    by_indicator = {item["indicator"]: item for item in result["indicators"]}
    assert by_indicator["/JavaScript"]["location"] and by_indicator["/JavaScript"]["reason"]
    reasons = {item["rule_id"]: item["weight"] for item in result["reasons"]}
    assert reasons["PDF-JAVASCRIPT"] == 25 and reasons["PDF-OPENACTION"] == 25
    assert result["rule_version"] == 1 and result["engine_version"] == "1.1"


def test_encrypted_pdf_is_never_rated_low(analyst):
    session, csrf = analyst
    body = post_pdf(session, csrf, build_pdf("encrypted")).json()
    assert body["case"]["status"] == "encrypted"
    assert body["case"]["severity"] is None and body["case"]["risk_score"] is None
    assert "Encrypted" in body["result"]["explanation"]


def test_malformed_pdf_is_rejected_and_its_file_removed(analyst, conn, settings):
    session, csrf = analyst
    response = post_pdf(session, csrf, b"%PDF-1.4\nthis is not a real pdf structure at all\n%%EOF")
    assert response.status_code == 422 and response.json()["error"]["code"] == "ANALYSIS_REJECTED"
    assert [row["status"] for row in case_rows(conn)] == ["rejected"]
    assert staged_files(settings) == []
    event = audit_events(conn, "case.analyze")[0]
    assert event["outcome"] == "failure" and json.loads(event["detail_json"])["reason"] == "parse_failed"
    stored = conn.execute("SELECT status, severity FROM analysis_results").fetchone()
    assert (stored["status"], stored["severity"]) == ("rejected", None)


def test_upload_is_staged_under_a_random_name_and_fully_audited(analyst, conn, settings, use_engine):
    use_engine(FakeEngine())
    session, csrf = analyst
    data = build_pdf()
    response = post_pdf(session, csrf, data, filename="quarterly report.pdf")
    case = response.json()["case"]

    names = staged_files(settings)
    assert len(names) == 1 and re.fullmatch(r"[0-9a-f]{32}\.pdf", names[0])
    assert (settings.staging_dir / names[0]).read_bytes() == data
    assert "staging" not in response.text and names[0] not in response.text
    assert case["filename"] == "quarterly report.pdf" and case["sha256"] == hashlib.sha256(data).hexdigest()

    submit = json.loads(audit_events(conn, "case.submit")[0]["detail_json"])
    analyze = json.loads(audit_events(conn, "case.analyze")[0]["detail_json"])
    assert submit == {"sha256": case["sha256"], "size_bytes": len(data)}
    assert analyze["rule_version"] == 1 and analyze["engine_version"] == "1.0" and analyze["severity"] == "low"
    assert "quarterly" not in json.dumps(AuditRepository(conn).list(limit=200)[0])
    assert AuditRepository(conn).verify_chain()["ok"]


def test_result_is_stored_as_reproducible_evidence(analyst, conn, use_engine):
    use_engine(FakeEngine())
    session, csrf = analyst
    case = post_pdf(session, csrf, build_pdf()).json()["case"]
    row = conn.execute("SELECT * FROM analysis_results WHERE case_id = ?", (case["id"],)).fetchone()
    stored = json.loads(row["result_json"])
    assert row["rule_version"] == 1 and row["engine_version"] == "1.0" and row["latency_ms"] is not None
    assert stored["sha256"] == case["sha256"] and stored["risk"]["rule_weights"] == dict(RULE_WEIGHTS)


def test_resubmitting_the_same_file_returns_the_existing_case(analyst, settings, use_engine, make_user, login):
    engine = use_engine(FakeEngine())
    session, csrf = analyst
    data = build_pdf()
    first = post_pdf(session, csrf, data)
    second = post_pdf(session, csrf, data, filename="renamed.pdf")
    assert first.status_code == 201 and second.status_code == 200
    assert second.json()["duplicate"] is True and second.json()["case"]["id"] == first.json()["case"]["id"]
    assert engine.calls == 1 and len(staged_files(settings)) == 1

    make_user("carol", "analyst")
    other, other_csrf = login("carol")
    third = post_pdf(other, other_csrf, data)
    assert third.status_code == 201 and third.json()["case"]["id"] != first.json()["case"]["id"]
    assert engine.calls == 2


def test_wrong_extension_is_rejected_before_anything_is_stored(analyst, conn, settings):
    session, csrf = analyst
    response = post_pdf(session, csrf, build_pdf(), filename="invoice.txt")
    assert response.status_code == 415 and response.json()["error"]["code"] == "UPLOAD_INVALID_TYPE"
    assert case_rows(conn) == [] and staged_files(settings) == []
    detail = json.loads(audit_events(conn, "case.submit")[0]["detail_json"])
    assert detail == {"reason": "invalid_type"}


@pytest.mark.parametrize("content", [b"", b"just some text pretending to be a pdf", b"%PDF"])
def test_content_that_is_not_a_pdf_is_rejected(analyst, conn, settings, content):
    session, csrf = analyst
    response = post_pdf(session, csrf, content)
    assert response.status_code == 422 and response.json()["error"]["code"] == "UPLOAD_INVALID_PDF"
    assert case_rows(conn) == [] and staged_files(settings) == []


def test_file_over_the_limit_is_rejected_and_audited(analyst, conn, settings):
    session, csrf = analyst
    response = post_pdf(session, csrf, b"%PDF-1.4\n" + b"x" * (SMALL_LIMIT + 100))
    assert response.status_code == 413 and response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"
    assert case_rows(conn) == [] and staged_files(settings) == []
    assert json.loads(audit_events(conn, "case.submit")[0]["detail_json"])["reason"] == "too_large"


def test_huge_body_is_refused_from_content_length(analyst, conn, settings):
    session, csrf = analyst
    response = post_pdf(session, csrf, b"%PDF-1.4\n" + b"x" * 300_000)
    assert response.status_code == 413 and response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"
    assert case_rows(conn) == [] and staged_files(settings) == []


def test_huge_chunked_body_without_content_length_is_cut_off(analyst, conn, settings):
    session, csrf = analyst
    boundary = "XBOUNDARY"
    head = f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="a.pdf"\r\n\r\n%PDF-1.4\n'

    def body():
        yield head.encode()
        for _ in range(30):
            yield b"x" * 10_000
        yield f"\r\n--{boundary}--\r\n".encode()

    response = session.post(
        "/cases",
        content=body(),
        headers={"content-type": f"multipart/form-data; boundary={boundary}", "X-CSRF-Token": csrf},
    )
    assert response.status_code == 413 and response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"
    assert case_rows(conn) == [] and staged_files(settings) == []


def test_oversized_json_body_is_refused_on_other_endpoints(client):
    response = client.post("/auth/login", json={"username": "a", "password": "x" * 100_000})
    assert response.status_code == 413 and response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"


@pytest.mark.parametrize(
    ("sent", "stored"),
    [
        ("../../evil.pdf", "evil.pdf"),
        ("C:\\Windows\\System32\\x.pdf", "x.pdf"),
        ("/etc/passwd.pdf", "passwd.pdf"),
        ("a" * 400 + ".pdf", ("a" * 400 + ".pdf")[:255]),
    ],
)
def test_filenames_are_display_only_and_never_reach_the_filesystem(
    analyst, settings, conn, use_engine, tmp_path, sent, stored
):
    use_engine(FakeEngine())
    session, csrf = analyst
    response = post_pdf(session, csrf, build_pdf(), filename=sent)
    if len(stored) == 255:
        assert response.status_code == 415  # truncation cut the extension: still a safe outcome
        return
    assert response.json()["case"]["filename"] == stored
    files = [p.relative_to(tmp_path).parts[0] for p in tmp_path.rglob("*") if p.is_file()]
    assert set(files) == {"data"}
    assert not list(tmp_path.rglob(stored))
    assert len(staged_files(settings)) == 1


def test_clean_filename_strips_control_characters_and_directories():
    assert clean_filename("bad\x00na\x1fme.pdf") == "badname.pdf"
    assert clean_filename("  report.pdf \r\n") == "report.pdf"
    assert clean_filename("..\\..\\up\\x.pdf") == "x.pdf"
    assert clean_filename("") == "upload.pdf" and clean_filename(None) == "upload.pdf"
    assert clean_filename("dir/") == "upload.pdf"


def test_missing_file_field_is_a_validation_error(analyst):
    session, csrf = analyst
    response = session.post("/cases", data={"note": "no file here"}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 422 and response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_upload_requires_login_csrf_and_the_upload_permission(client, conn, settings, make_user, login):
    assert client.post("/cases", files={"file": ("a.pdf", build_pdf(), "application/pdf")}).status_code == 401

    make_user("alice", "analyst")
    session, _ = login("alice")
    no_csrf = session.post("/cases", files={"file": ("a.pdf", build_pdf(), "application/pdf")})
    assert no_csrf.status_code == 403 and no_csrf.json()["error"]["code"] == "CSRF_FAILED"

    make_user("vince", "viewer")
    viewer, viewer_csrf = login("vince")
    denied = post_pdf(viewer, viewer_csrf, build_pdf())
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "FORBIDDEN"
    assert case_rows(conn) == [] and staged_files(settings) == []
    detail = json.loads(audit_events(conn, "authz.denied")[0]["detail_json"])
    assert detail["permission"] == "case.upload"


@pytest.mark.parametrize(
    ("error", "status", "code", "reason", "case_status"),
    [
        (PDFValidationError("PDF exceeds 10 MB limit"), 422, "ANALYSIS_REJECTED", "validation", "rejected"),
        (SafeParserError("PDF analysis timed out"), 422, "ANALYSIS_REJECTED", "timeout", "rejected"),
        (SafeParserError("PDF analysis memory limit exceeded"), 422, "ANALYSIS_REJECTED", "memory_limit", "rejected"),
        (SafeParserError("PDF analysis failed"), 422, "ANALYSIS_REJECTED", "parse_failed", "rejected"),
        (SafeParserError("secret-internal-detail"), 503, "ANALYSIS_UNAVAILABLE", "worker_error", "failed"),
        (RuntimeError("secret-internal-detail"), 503, "ANALYSIS_UNAVAILABLE", "worker_error", "failed"),
    ],
)
def test_engine_failures_map_to_safe_outcomes(
    analyst, conn, settings, use_engine, error, status, code, reason, case_status
):
    use_engine(FakeEngine(error=error))
    session, csrf = analyst
    response = post_pdf(session, csrf, build_pdf())
    assert response.status_code == status and response.json()["error"]["code"] == code
    assert "secret-internal-detail" not in response.text
    assert [row["status"] for row in case_rows(conn)] == [case_status]
    stored = json.loads(conn.execute("SELECT result_json FROM analysis_results").fetchone()[0])
    assert stored["reason"] == reason and stored["explanation"] and stored["recommended_action"]
    assert "secret-internal-detail" not in json.dumps(AuditRepository(conn).list(limit=200)[0])
    # hostile files are not kept; transient failures keep the file so the analysis can be re-run
    assert len(staged_files(settings)) == (0 if case_status == "rejected" else 1)


def test_result_for_a_different_file_is_treated_as_an_integrity_failure(analyst, conn, use_engine):
    use_engine(FakeEngine(sha="f" * 64))
    session, csrf = analyst
    response = post_pdf(session, csrf, build_pdf())
    assert response.status_code == 503
    assert (
        json.loads(conn.execute("SELECT result_json FROM analysis_results").fetchone()[0])["reason"]
        == "integrity_mismatch"
    )


def test_runner_reports_busy_instead_of_queueing_forever(tmp_path):
    settings = Settings(data_dir=tmp_path, max_concurrent_analyses=1, analysis_wait_seconds=0)
    runner = AnalysisRunner(settings, analyze=FakeEngine())
    runner._gate.acquire()
    outcome = runner.run(tmp_path / "x.pdf")
    assert outcome.status == "failed" and outcome.result["reason"] == "busy"
    runner._gate.release()
    (tmp_path / "x.pdf").write_bytes(b"data")
    assert runner.run(tmp_path / "x.pdf").status == "completed"


def test_default_rules_are_seeded_once_from_the_engine(conn, settings):
    from backend.app.main import create_app

    create_app(settings)
    create_app(settings)
    rows = conn.execute("SELECT * FROM rule_config").fetchall()
    assert len(rows) == 1
    assert json.loads(rows[0]["weights_json"]) == RULE_WEIGHTS
    assert json.loads(rows[0]["thresholds_json"]) == THRESHOLDS


def test_staging_only_accepts_generated_names(tmp_path):
    area = StagingArea(tmp_path)
    for bad in ["../x.pdf", "x.pdf", "A" * 32 + ".pdf", "/abs/path.pdf", "a" * 32 + ".exe", "a" * 32 + ".pdf/../x"]:
        with pytest.raises(ValueError):
            area.path(bad)
    name = area.new_name()
    assert re.fullmatch(r"[0-9a-f]{32}\.pdf", name)


def test_staging_commit_and_discard(tmp_path):
    area = StagingArea(tmp_path)
    name = area.new_name()
    area.part_path(name).write_bytes(b"data")
    area.commit(name)
    assert area.path(name).read_bytes() == b"data" and not area.part_path(name).exists()
    area.discard(name)
    area.discard(name)
    assert list(tmp_path.iterdir()) == []
