import hashlib
import json
from types import SimpleNamespace

import pytest

from backend.app.repository.audit import AuditRepository
from backend.app.repository.cases import CaseRepository
from backend.app.services.case_queries import canonical_json
from backend.security_engine.safe_parser import SafeParserError
from tests.api.helpers import FakeEngine, audit_events, case_rows, post_pdf, staged_files
from tests.api.pdf_factory import build_pdf

MISSING_ID = "0" * 32


@pytest.fixture
def world(make_user, login, use_engine):
    for name, role in (("alice", "analyst"), ("carol", "analyst"), ("vince", "viewer"), ("rootadmin", "admin")):
        make_user(name, role)
    return SimpleNamespace(
        engine=use_engine(FakeEngine()),
        alice=login("alice"),
        carol=login("carol"),
        viewer=login("vince"),
        admin=login("rootadmin"),
    )


def submit(world, who, marker, clock=None, severity="low", score=0):
    world.engine.severity, world.engine.score = severity, score
    session, csrf = who
    response = post_pdf(session, csrf, build_pdf("benign", marker), filename=f"{marker}.pdf")
    assert response.status_code == 201, response.text
    if clock:
        clock.advance(10)
    return response.json()["case"]


def csrf_header(who):
    return {"X-CSRF-Token": who[1]}


def delete(who, case_id, confirm="true"):
    return who[0].delete(f"/cases/{case_id}?confirm={confirm}", headers=csrf_header(who))


def rerun(who, case_id):
    return who[0].post(f"/cases/{case_id}/rerun", headers=csrf_header(who))


def test_listing_is_scoped_by_role(world):
    submit(world, world.alice, "alpha")
    submit(world, world.alice, "beta")
    submit(world, world.carol, "gamma")
    totals = {
        name: getattr(world, name)[0].get("/cases").json()["total"] for name in ("alice", "carol", "viewer", "admin")
    }
    assert totals == {"alice": 2, "carol": 1, "viewer": 3, "admin": 3}
    names = {item["filename"] for item in world.alice[0].get("/cases").json()["items"]}
    assert names == {"alpha.pdf", "beta.pdf"}


def test_filters_search_and_pagination(world, clock):
    submit(world, world.alice, "invoice", clock)
    high = submit(world, world.alice, "report", clock, severity="high", score=70)
    submit(world, world.alice, "memo", clock)
    session = world.alice[0]

    assert [c["filename"] for c in session.get("/cases").json()["items"]] == ["memo.pdf", "report.pdf", "invoice.pdf"]
    assert session.get("/cases?severity=high").json()["items"][0]["id"] == high["id"]
    assert session.get("/cases?status=completed").json()["total"] == 3
    assert session.get("/cases?status=rejected").json()["total"] == 0
    assert session.get("/cases?q=inv").json()["total"] == 1
    assert session.get(f"/cases?q={high['sha256'][:12]}").json()["total"] == 1

    page = session.get("/cases?limit=2&offset=0").json()
    assert (len(page["items"]), page["total"], page["limit"]) == (2, 3, 2)
    assert len(session.get("/cases?limit=2&offset=2").json()["items"]) == 1


@pytest.mark.parametrize(
    "query", ["status=bogus", "severity=critical", "limit=0", "limit=201", "offset=-1", "q=" + "x" * 101]
)
def test_invalid_list_parameters_are_rejected(world, query):
    response = world.alice[0].get(f"/cases?{query}")
    assert response.status_code == 422 and response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_summary_counts_are_scoped(world):
    submit(world, world.alice, "alpha", severity="high", score=70)
    submit(world, world.alice, "beta")
    submit(world, world.carol, "gamma")
    mine = world.alice[0].get("/cases/summary").json()
    assert mine == {
        "total": 2,
        "by_status": {"queued": 0, "processing": 0, "completed": 2, "encrypted": 0, "rejected": 0, "failed": 0},
        "by_severity": {"low": 1, "medium": 0, "high": 1},
    }
    assert world.viewer[0].get("/cases/summary").json()["total"] == 3


def test_case_endpoints_require_login(client):
    for path in ("/cases", "/cases/summary", f"/cases/{MISSING_ID}", f"/cases/{MISSING_ID}/export"):
        assert client.get(path).status_code == 401


def test_detail_returns_evidence_history_and_available_actions(world):
    case = submit(world, world.alice, "alpha")
    body = world.alice[0].get(f"/cases/{case['id']}").json()
    assert body["case"]["id"] == case["id"] and body["result"]["rule_version"] == 1
    assert body["result"]["explanation"] and len(body["history"]) == 1
    assert body["available_actions"] == ["rerun", "delete", "export"]
    assert "staged_name" not in json.dumps(body) and "owner_id" not in json.dumps(body)


def test_viewer_can_read_any_case_but_has_no_actions(world):
    case = submit(world, world.alice, "alpha")
    body = world.viewer[0].get(f"/cases/{case['id']}").json()
    assert body["case"]["id"] == case["id"] and body["available_actions"] == []


def test_someone_elses_case_looks_exactly_like_a_missing_one_and_is_logged(world, conn):
    case = submit(world, world.alice, "secret-plan")
    forbidden = world.carol[0].get(f"/cases/{case['id']}")
    missing = world.carol[0].get(f"/cases/{MISSING_ID}")
    assert forbidden.status_code == missing.status_code == 404
    assert forbidden.json()["error"]["code"] == missing.json()["error"]["code"] == "NOT_FOUND"
    assert forbidden.json()["error"]["message"] == missing.json()["error"]["message"]
    assert "secret-plan" not in forbidden.text and case["sha256"] not in forbidden.text

    denied = audit_events(conn, "authz.denied")
    assert len(denied) == 1
    assert denied[0]["actor_username"] == "carol" and denied[0]["target_id"] == case["id"]
    assert json.loads(denied[0]["detail_json"]) == {"action": "case.read"}


def test_malformed_ids_are_handled_safely(world):
    assert world.alice[0].get("/cases/not-a-real-id").status_code == 404
    assert world.alice[0].get("/cases/" + "a" * 65).status_code == 422
    assert world.alice[0].get("/cases/%27%20OR%201=1--").status_code == 404


def test_rerun_adds_a_new_result_and_keeps_history(world, conn):
    case = submit(world, world.alice, "alpha")
    response = rerun(world.alice, case["id"])
    assert response.status_code == 200 and response.json()["duplicate"] is False
    assert response.json()["case"]["status"] == "completed" and world.engine.calls == 2
    assert len(world.alice[0].get(f"/cases/{case['id']}").json()["history"]) == 2
    assert json.loads(audit_events(conn, "case.rerun")[0]["detail_json"]) == {"previous_status": "completed"}
    assert len(audit_events(conn, "case.analyze")) == 2


def test_rerun_is_limited_to_the_owner_and_to_roles_with_the_permission(world, conn):
    case = submit(world, world.alice, "alpha")
    assert rerun(world.carol, case["id"]).status_code == 404
    assert rerun(world.viewer, case["id"]).status_code == 403
    assert world.engine.calls == 1
    assert [json.loads(e["detail_json"])["action"] for e in audit_events(conn, "authz.denied") if e["target_id"]] == [
        "case.rerun"
    ]
    assert rerun(world.admin, case["id"]).status_code == 200


def test_rerun_needs_a_csrf_token(world):
    case = submit(world, world.alice, "alpha")
    response = world.alice[0].post(f"/cases/{case['id']}/rerun")
    assert response.status_code == 403 and response.json()["error"]["code"] == "CSRF_FAILED"
    assert world.engine.calls == 1


def test_rerun_conflicts_when_the_file_is_gone_or_already_processing(world, conn, settings):
    gone = submit(world, world.alice, "alpha")
    for path in settings.staging_dir.iterdir():
        path.unlink()
    assert rerun(world.alice, gone["id"]).status_code == 409
    assert CaseRepository(conn).get(gone["id"])["staged_name"] is None

    busy = submit(world, world.alice, "beta")
    CaseRepository(conn).update_status(busy["id"], "processing", 1)
    calls = world.engine.calls
    assert rerun(world.alice, busy["id"]).json()["error"]["code"] == "CONFLICT"
    assert world.engine.calls == calls


def test_rejected_case_cannot_be_rerun_because_its_file_was_discarded(world, conn, use_engine):
    use_engine(FakeEngine(error=SafeParserError("PDF analysis failed")))
    session, csrf = world.alice
    assert post_pdf(session, csrf, build_pdf()).status_code == 422
    case_id = case_rows(conn)[0]["id"]
    assert rerun(world.alice, case_id).status_code == 409


def test_failed_analysis_can_be_recovered_with_a_rerun(world, conn, use_engine):
    use_engine(FakeEngine(error=RuntimeError("worker crashed")))
    session, csrf = world.alice
    assert post_pdf(session, csrf, build_pdf()).status_code == 503
    case = case_rows(conn)[0]
    assert case["status"] == "failed" and case["staged_name"]

    use_engine(FakeEngine())
    response = rerun(world.alice, case["id"])
    assert response.status_code == 200 and response.json()["case"]["status"] == "completed"


def test_delete_needs_explicit_confirmation(world, conn):
    case = submit(world, world.alice, "alpha")
    for confirm in ("false", "0", ""):
        response = delete(world.alice, case["id"], confirm)
        assert response.status_code in (422, 428)
    assert delete(world.alice, case["id"], "false").json()["error"]["code"] == "CONFIRMATION_REQUIRED"
    assert world.alice[0].get(f"/cases/{case['id']}").status_code == 200
    assert audit_events(conn, "case.delete") == []


def test_delete_hides_the_case_removes_the_file_and_keeps_the_evidence(world, conn, settings):
    case = submit(world, world.alice, "alpha")
    response = delete(world.alice, case["id"])
    assert response.status_code == 200 and response.json() == {"status": "deleted"}

    assert world.alice[0].get(f"/cases/{case['id']}").status_code == 404
    assert world.alice[0].get("/cases").json()["total"] == 0
    assert world.viewer[0].get(f"/cases/{case['id']}").status_code == 404
    assert staged_files(settings) == []
    assert conn.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0] == 1
    assert audit_events(conn, "case.delete")[0]["target_id"] == case["id"]
    assert AuditRepository(conn).verify_chain()["ok"]

    again = post_pdf(*world.alice, build_pdf("benign", "alpha"), filename="alpha.pdf")
    assert again.status_code == 201 and again.json()["case"]["id"] != case["id"]


def test_delete_authorization(world):
    mine = submit(world, world.alice, "alpha")
    assert delete(world.carol, mine["id"]).status_code == 404
    assert delete(world.viewer, mine["id"]).status_code == 403
    assert world.alice[0].delete(f"/cases/{mine['id']}?confirm=true").json()["error"]["code"] == "CSRF_FAILED"
    assert delete(world.admin, mine["id"]).status_code == 200


def test_cannot_delete_a_case_that_is_being_analysed(world, conn):
    case = submit(world, world.alice, "alpha")
    CaseRepository(conn).update_status(case["id"], "processing", 1)
    assert delete(world.alice, case["id"]).json()["error"]["code"] == "CONFLICT"


def test_export_is_a_sanitized_attachment_with_a_verifiable_hash(world, conn, settings):
    case = submit(world, world.alice, "quarterly")
    response = world.alice[0].get(f"/cases/{case['id']}/export")
    assert response.status_code == 200
    assert response.headers["content-disposition"] == f'attachment; filename="pdfguard-case-{case["id"]}.json"'
    report = response.json()

    body = {key: value for key, value in report.items() if key != "content_sha256"}
    assert report["content_sha256"] == hashlib.sha256(canonical_json(body).encode("ascii")).hexdigest()
    assert report["case"]["sha256"] == case["sha256"] and report["case"]["filename"] == "quarterly.pdf"
    assert report["analysis"]["severity"] == "low" and report["analysis"]["explanation"]
    assert report["rule_set"]["version"] == 1 and report["rule_set"]["weights"]["/Launch"] == 45
    assert "not from proof of malware" in report["notice"]
    assert [e["action"] for e in report["audit_trail"]] == ["case.submit", "case.analyze"]

    owner = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
    staged = case_rows(conn)[0]["staged_name"]
    request_ids = [e["request_id"] for e in AuditRepository(conn).list(limit=50)[0] if e["request_id"]]
    for secret in (owner, "alice", staged, "testclient", "scrypt", *request_ids):
        assert secret not in response.text


def test_export_is_audited_and_appears_in_the_next_reports_trail(world, conn):
    case = submit(world, world.alice, "alpha")
    first = world.alice[0].get(f"/cases/{case['id']}/export").json()
    event = audit_events(conn, "case.export")[0]
    assert json.loads(event["detail_json"]) == {"format": "json", "content_sha256": first["content_sha256"]}
    second = world.alice[0].get(f"/cases/{case['id']}/export").json()
    assert [e["action"] for e in second["audit_trail"]] == ["case.submit", "case.analyze", "case.export"]


def test_export_of_a_rejected_case_explains_why(world, conn, use_engine):
    use_engine(FakeEngine(error=SafeParserError("PDF analysis failed")))
    post_pdf(*world.alice, build_pdf())
    case_id = case_rows(conn)[0]["id"]
    report = world.alice[0].get(f"/cases/{case_id}/export").json()
    assert report["case"]["status"] == "rejected"
    assert report["analysis"]["reason_code"] == "parse_failed" and report["analysis"]["severity"] is None


def test_export_authorization(world, conn):
    case = submit(world, world.alice, "alpha")
    assert world.carol[0].get(f"/cases/{case['id']}/export").status_code == 404
    denied = world.viewer[0].get(f"/cases/{case['id']}/export")
    assert denied.status_code == 403 and "alpha" not in denied.text
    assert world.admin[0].get(f"/cases/{case['id']}/export").status_code == 200
    permissions = [json.loads(e["detail_json"]).get("permission") for e in audit_events(conn, "authz.denied")]
    assert "case.export" in permissions


def test_begin_processing_is_a_compare_and_set(world, conn):
    case = submit(world, world.alice, "alpha")
    repo = CaseRepository(conn)
    assert repo.begin_processing(case["id"], 5) is True
    assert repo.begin_processing(case["id"], 6) is False
    assert repo.begin_processing(MISSING_ID, 7) is False


def test_audit_trail_per_case_is_ordered_and_scoped(world, conn):
    first = submit(world, world.alice, "alpha")
    submit(world, world.alice, "beta")
    events = AuditRepository(conn).list_for_target("case", first["id"])
    assert [e["action"] for e in events] == ["case.submit", "case.analyze"]
    assert all(e["target_id"] == first["id"] for e in events)
