import json
from types import SimpleNamespace

import pytest

from backend.app.repository.rules import RuleConfigRepository
from backend.app.services.rules import ensure_default_rules
from backend.security_engine.analyzer import analyze_pdf
from backend.security_engine.risk_score import RULE_WEIGHTS, THRESHOLDS, calculate_risk
from backend.security_engine.safe_parser import safe_analyze_pdf
from tests.api.helpers import FakeEngine, audit_events, post_pdf
from tests.api.pdf_factory import build_pdf

JS_INDICATORS = [{"indicator": "/JavaScript"}, {"indicator": "/JS"}, {"indicator": "/OpenAction"}]


@pytest.fixture
def world(make_user, login):
    for name, role in (("alice", "analyst"), ("vince", "viewer"), ("rootadmin", "admin")):
        make_user(name, role)
    return SimpleNamespace(alice=login("alice"), viewer=login("vince"), admin=login("rootadmin"))


def put_rules(who, body, confirm="true"):
    return who[0].put(
        f"/rules?confirm={confirm}", json={"reason": "tuning for the demo", **body}, headers={"X-CSRF-Token": who[1]}
    )


def rerun(who, case_id):
    return who[0].post(f"/cases/{case_id}/rerun", headers={"X-CSRF-Token": who[1]})


def version_count(conn):
    return len(RuleConfigRepository(conn).list_versions())


def test_engine_defaults_are_unchanged_when_no_rules_are_given():
    assert calculate_risk(JS_INDICATORS) == calculate_risk(JS_INDICATORS, dict(RULE_WEIGHTS), dict(THRESHOLDS))
    assert calculate_risk(JS_INDICATORS)["risk_score"] == 70


def test_engine_applies_and_reports_custom_rules():
    weights = {**RULE_WEIGHTS, "/JS": 5, "/OpenAction": 5}
    result = calculate_risk(JS_INDICATORS, weights, {"medium": 10, "high": 90})
    assert result["risk_score"] == 35 and result["severity"] == "medium"
    assert result["rule_weights"]["/JS"] == 5 and result["thresholds"] == {"medium": 10, "high": 90}


@pytest.mark.parametrize(
    ("weights", "thresholds"),
    [
        ("not a dict", None),
        ({"/JS": True}, None),
        ({"/JS": 5.5}, None),
        ({"/JS": -1}, None),
        ({"/JS": 101}, None),
        ({1: 5}, None),
        (None, {"medium": 30}),
        (None, {"medium": 80, "high": 70}),
        (None, {"medium": 0, "high": 70}),
        (None, {"medium": 30, "high": 101}),
        (None, {"medium": "30", "high": 70}),
    ],
)
def test_engine_rejects_invalid_rules(weights, thresholds):
    with pytest.raises(ValueError):
        calculate_risk(JS_INDICATORS, weights, thresholds)


def test_analyzer_and_safe_parser_accept_rules(tmp_path):
    path = tmp_path / "x.pdf"
    path.write_bytes(build_pdf("javascript"))
    default = analyze_pdf(path)
    tuned = analyze_pdf(path, {"weights": {**RULE_WEIGHTS, "/OpenAction": 0}, "thresholds": {"medium": 30, "high": 60}})
    assert default["risk"]["risk_score"] == 70 and tuned["risk"]["risk_score"] == 45
    assert tuned["risk"]["severity"] == "medium" and tuned["risk"]["thresholds"]["high"] == 60
    assert (
        safe_analyze_pdf(path, rules={"weights": dict(RULE_WEIGHTS), "thresholds": dict(THRESHOLDS)})["risk"][
            "risk_score"
        ]
        == 70
    )
    with pytest.raises(ValueError):
        safe_analyze_pdf(path, rules="nope")


def test_current_rules_are_readable_by_analysts_and_admins_only(world, client):
    for who in (world.alice, world.admin):
        body = who[0].get("/rules").json()
        assert body["version"] == 1 and body["changed_by"] == "system" and body["weights"] == RULE_WEIGHTS
        assert body["editable_rules"] == list(RULE_WEIGHTS) and body["editable_thresholds"] == ["medium", "high"]
    assert world.viewer[0].get("/rules").status_code == 403
    assert client.get("/rules").status_code == 401


def test_analyst_cannot_change_rules_and_the_attempt_is_logged(world, conn):
    response = put_rules(world.alice, {"weights": {"/JS": 5}})
    assert response.status_code == 403 and response.json()["error"]["code"] == "FORBIDDEN"
    assert version_count(conn) == 1
    assert json.loads(audit_events(conn, "authz.denied")[0]["detail_json"])["permission"] == "rules.write"


def test_rule_change_needs_confirmation_and_csrf(world, conn):
    assert (
        put_rules(world.admin, {"weights": {"/JS": 5}}, confirm="false").json()["error"]["code"]
        == "CONFIRMATION_REQUIRED"
    )
    no_csrf = world.admin[0].put("/rules?confirm=true", json={"reason": "no token", "weights": {"/JS": 5}})
    assert no_csrf.json()["error"]["code"] == "CSRF_FAILED"
    assert version_count(conn) == 1


def test_confirmed_change_creates_a_new_immutable_version(world, conn):
    response = put_rules(world.admin, {"weights": {"/JS": 5}, "thresholds": {"high": 80}})
    assert response.status_code == 200
    created = response.json()
    assert (
        created["version"] == 2 and created["changed_by"] == "rootadmin" and created["reason"] == "tuning for the demo"
    )
    assert created["weights"]["/JS"] == 5 and created["weights"]["/Launch"] == 45
    assert created["thresholds"] == {"medium": 30, "high": 80}

    versions = world.alice[0].get("/rules/versions").json()["items"]
    assert [v["version"] for v in versions] == [2, 1]
    assert versions[1]["weights"] == RULE_WEIGHTS and versions[1]["changed_by"] == "system"
    assert world.alice[0].get("/rules").json()["version"] == 2


def test_rule_change_is_audited_with_exactly_what_changed(world, conn):
    put_rules(world.admin, {"weights": {"/JS": 5}, "thresholds": {"high": 80}})
    event = audit_events(conn, "rules.change")[0]
    assert event["actor_username"] == "rootadmin" and event["outcome"] == "success" and event["target_id"] == "2"
    detail = json.loads(event["detail_json"])
    assert detail["from_version"] == 1 and detail["to_version"] == 2 and detail["reason"] == "tuning for the demo"
    assert detail["changes"] == [
        {"rule": "/JS", "old": 20, "new": 5},
        {"rule": "thresholds.high", "old": 70, "new": 80},
    ]


@pytest.mark.parametrize(
    "body",
    [
        {"weights": {"/Bogus": 5}},
        {"weights": {"/JS": 101}},
        {"weights": {"/JS": -1}},
        {"weights": {"/JS": 5.5}},
        {"weights": {"/JS": "5"}},
        {"weights": {"/JS": True}},
        {"thresholds": {"critical": 90}},
        {"thresholds": {"medium": 80}},
        {"thresholds": {"high": 101}},
        {"thresholds": {"medium": 0}},
        {},
        {"weights": {"/JS": 20}},
        {"weights": {"/JS": 5}, "unexpected": 1},
    ],
)
def test_invalid_rule_changes_are_rejected_without_creating_a_version(world, conn, body):
    response = put_rules(world.admin, body)
    assert response.status_code == 422 and response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert version_count(conn) == 1


@pytest.mark.parametrize("reason", ["", "no", "x" * 201])
def test_a_reason_is_required(world, conn, reason):
    response = world.admin[0].put(
        "/rules?confirm=true", json={"reason": reason, "weights": {"/JS": 5}}, headers={"X-CSRF-Token": world.admin[1]}
    )
    assert response.status_code == 422 and version_count(conn) == 1
    missing = world.admin[0].put(
        "/rules?confirm=true", json={"weights": {"/JS": 5}}, headers={"X-CSRF-Token": world.admin[1]}
    )
    assert missing.status_code == 422


def test_stale_base_version_is_a_conflict(world, conn):
    assert put_rules(world.admin, {"weights": {"/JS": 5}, "base_version": 1}).status_code == 200
    stale = put_rules(world.admin, {"weights": {"/JS": 6}, "base_version": 1})
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "CONFLICT"
    assert put_rules(world.admin, {"weights": {"/JS": 6}, "base_version": 2}).json()["version"] == 3
    assert version_count(conn) == 3


def test_changing_a_rule_changes_the_next_result_and_both_are_traceable(world, conn):
    first = post_pdf(*world.alice, build_pdf("javascript")).json()
    case_id = first["case"]["id"]
    assert (first["result"]["risk_score"], first["result"]["severity"], first["result"]["rule_version"]) == (
        70,
        "high",
        1,
    )

    assert put_rules(world.admin, {"weights": {"/OpenAction": 5, "/JavaScript": 5}}).status_code == 200
    second = rerun(world.alice, case_id).json()["result"]
    assert (second["risk_score"], second["severity"], second["rule_version"]) == (30, "medium", 2)
    assert {r["rule_id"]: r["weight"] for r in second["reasons"]} == {
        "PDF-OPENACTION": 5,
        "PDF-JAVASCRIPT": 5,
        "PDF-JS": 20,
    }

    detail = world.alice[0].get(f"/cases/{case_id}").json()
    assert [(h["rule_version"], h["severity"]) for h in detail["history"]] == [(2, "medium"), (1, "high")]
    assert detail["case"]["severity"] == "medium"

    report = world.alice[0].get(f"/cases/{case_id}/export").json()
    assert report["rule_set"]["version"] == 2 and report["rule_set"]["weights"]["/JavaScript"] == 5
    assert [h["rule_version"] for h in report["history"]] == [2, 1]

    analyses = [json.loads(e["detail_json"]) for e in audit_events(conn, "case.analyze")]
    assert sorted(a["rule_version"] for a in analyses) == [1, 2]
    assert audit_events(conn, "rules.change")[0]["actor_username"] == "rootadmin"


def test_a_threshold_change_alone_changes_the_severity(world):
    case_id = post_pdf(*world.alice, build_pdf("javascript")).json()["case"]["id"]
    assert put_rules(world.admin, {"thresholds": {"high": 80}}).status_code == 200
    result = rerun(world.alice, case_id).json()["result"]
    assert (result["risk_score"], result["severity"], result["thresholds"]) == (
        70,
        "medium",
        {"medium": 30, "high": 80},
    )


def test_engine_receives_the_current_rule_version(world, use_engine):
    engine = use_engine(FakeEngine())
    post_pdf(*world.alice, build_pdf("benign", "1"))
    assert engine.last_rules == {"weights": RULE_WEIGHTS, "thresholds": THRESHOLDS}
    put_rules(world.admin, {"weights": {"/JS": 5}})
    post_pdf(*world.alice, build_pdf("benign", "2"))
    assert engine.last_rules["weights"]["/JS"] == 5


def test_result_scored_with_different_rules_than_recorded_is_rejected(world, conn, use_engine):
    stale = FakeEngine()
    use_engine(lambda path, timeout_seconds, memory_limit_mb, rules=None: stale(path, timeout_seconds, memory_limit_mb))
    put_rules(world.admin, {"weights": {"/JS": 5}})
    response = post_pdf(*world.alice, build_pdf())
    assert response.status_code == 503
    stored = conn.execute("SELECT rule_version, result_json FROM analysis_results").fetchone()
    assert stored["rule_version"] == 2 and json.loads(stored["result_json"])["reason"] == "integrity_mismatch"

def test_upgrade_appends_missing_rules_once_and_preserves_custom_weights(conn):
    repo = RuleConfigRepository(conn)
    old_weights = {name: 0 for name in RULE_WEIGHTS if name != "/SubmitForm"}
    old = repo.create_version(weights=old_weights, thresholds={"medium": 12, "high": 81},
                              reason="Previous installation", created_by=None, now=1)
    ensure_default_rules(conn)
    ensure_default_rules(conn)
    current = repo.get_current()
    assert current["version"] == old["version"] + 1
    assert current["weights"] == {**old_weights, "/SubmitForm": 30}
    assert current["thresholds"] == old["thresholds"]
    assert repo.get(old["version"]) == old
    assert len(audit_events(conn, "rules.change")) == 1
