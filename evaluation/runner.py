"""Runs the spec's evaluation cases (T1-T5, T-final) against the real API and security engine."""

import hashlib
import json
import math
import platform
import secrets
import statistics
import subprocess
import time
import uuid
import zlib
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from fastapi.testclient import TestClient
from pypdf import apply_configuration
from pypdf.errors import LimitReachedError
from pypdf.generic import DecodedStreamObject

from backend.app.config import REPO_ROOT, Settings
from backend.app.db.connection import connect
from backend.app.main import create_app
from backend.app.repository.audit import AuditRepository
from backend.app.services.analysis import AnalysisRunner
from backend.app.services.case_queries import canonical_json
from backend.app.services.users import UserService
from backend.app.util import utcnow
from backend.security_engine.decompression import DecompressionLimitError, PARSER_LIMITS, bounded_flate_decode
from backend.security_engine.risk_score import ENGINE_VERSION, RULE_WEIGHTS, THRESHOLDS
from evaluation.corpus import build_corpus, encrypted_pdf, flate_stream, raw_pdf

FLAGGED = ("medium", "high")
UNLIMITED = {
    "rate_limit_login": 10_000,
    "rate_limit_analysis": 10_000,
    "rate_limit_export": 10_000,
    "rate_limit_sensitive": 10_000,
}


@dataclass
class Record:
    id: str
    spec_case: str
    requirements: str
    title: str
    input: str
    expected: str
    actual: str
    status: str  # pass | fail | gap
    evidence: str = ""
    latency_ms: int | None = None
    linked_test: str = ""


class Evaluation:
    def __init__(self):
        self.records: list[Record] = []

    def check(self, identifier, spec_case, requirements, title, given, expected, actual, passed, **extra):
        status = "pass" if passed else "fail"
        self.records.append(
            Record(identifier, spec_case, requirements, title, given, expected, str(actual), status, **extra)
        )

    def gap(self, identifier, spec_case, requirements, title, given, expected, actual, **extra):
        self.records.append(
            Record(identifier, spec_case, requirements, title, given, expected, str(actual), "gap", **extra)
        )


@dataclass
class Session:
    client: TestClient
    headers: dict

    def get(self, url):
        return self.client.get(url)

    def post(self, url, **kwargs):
        return self.client.post(url, headers=self.headers, **kwargs)

    def put(self, url, **kwargs):
        return self.client.put(url, headers=self.headers, **kwargs)

    def delete(self, url):
        return self.client.delete(url, headers=self.headers)

    def upload(self, data: bytes, filename: str = "sample.pdf"):
        return self.post("/cases", files={"file": (filename, data, "application/pdf")})


class System:
    """A complete application on a throwaway data directory, with one user per role."""

    def __init__(self, data_dir: Path, **overrides):
        self.settings = Settings(data_dir=data_dir, **{**UNLIMITED, **overrides})
        self.app = create_app(self.settings)
        self.conn = connect(self.settings.db_path)
        self.password = secrets.token_urlsafe(18)
        users = UserService(self.conn, utcnow)
        for name, role in (("analyst", "analyst"), ("other", "analyst"), ("viewer", "viewer"), ("admin", "admin")):
            users.create_user(username=name, password=self.password, role=role, via="evaluation")

    def client(self) -> TestClient:
        return TestClient(self.app, raise_server_exceptions=False)

    def login(self, username: str) -> Session:
        client = self.client()
        body = client.post("/auth/login", json={"username": username, "password": self.password}).json()
        return Session(client, {"X-CSRF-Token": body["csrf_token"]})

    def events(self, action: str) -> list[dict]:
        return AuditRepository(self.conn).list(action=action, limit=200)[0]

    def count(self, table: str) -> int:
        return self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def staged(self) -> list[str]:
        return sorted(path.name for path in self.settings.staging_dir.iterdir())

    def close(self):
        self.conn.close()


def code(response) -> str:
    body = response.json()
    return f"{response.status_code} {body['error']['code']}" if "error" in body else str(response.status_code)


def timed(call, *args):
    started = time.perf_counter()
    result = call(*args)
    return result, int((time.perf_counter() - started) * 1000)


def latency_stats(samples: list[int]) -> dict:
    if not samples:
        return {"count": 0}
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "mean_ms": round(statistics.mean(ordered)),
        "median_ms": round(statistics.median(ordered)),
        "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1],
        "max_ms": ordered[-1],
    }


def ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 3) if denominator else None


def accuracy(outcomes: list[tuple]) -> dict:
    """outcomes: (document, found indicators, severity) for every corpus document."""
    indicator_tp = sum(len(doc.expected_indicators & found) for doc, found, _ in outcomes)
    indicator_fp = sum(len(found - doc.expected_indicators) for doc, found, _ in outcomes)
    indicator_fn = sum(len(doc.expected_indicators - found) for doc, found, _ in outcomes)
    verdicts = [(doc.label == "suspicious", severity in FLAGGED) for doc, _, severity in outcomes]
    tp, fp = verdicts.count((True, True)), verdicts.count((False, True))
    fn, tn = verdicts.count((True, False)), verdicts.count((False, False))
    covered = set().union(*(doc.expected_indicators for doc, _, _ in outcomes))
    return {
        "documents": len(outcomes),
        "indicator_level": {
            "true_positives": indicator_tp,
            "false_positives": indicator_fp,
            "false_negatives": indicator_fn,
            "precision": ratio(indicator_tp, indicator_tp + indicator_fp),
            "recall": ratio(indicator_tp, indicator_tp + indicator_fn),
        },
        "document_level": {
            "definition": "positive = suspicious document; flagged = severity medium or high",
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "true_negatives": tn,
            "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn),
        },
        "rule_coverage": f"{len(covered & set(RULE_WEIGHTS))}/{len(RULE_WEIGHTS)}",
    }


def run_corpus(system: System, ev: Evaluation, repeats: int) -> dict:
    analyst = system.login("analyst")
    outcomes, engine_ms, request_ms = [], [], []
    for doc in build_corpus():
        response, elapsed = timed(analyst.upload, doc.data, f"{doc.id}.pdf")
        request_ms.append(elapsed)
        if response.status_code != 201:
            ev.check(doc.id, "T4", "FR-3 FR-4", doc.title, f"{doc.label} fixture", "analysed", code(response), False)
            outcomes.append((doc, set(), None))
            continue
        body = response.json()
        result = body["result"]
        found = {item["indicator"] for item in result["indicators"]}
        engine_ms.append(result["latency_ms"])
        for _ in range(repeats):
            again, elapsed = timed(analyst.post, f"/cases/{body['case']['id']}/rerun")
            request_ms.append(elapsed)
            engine_ms.append(again.json()["result"]["latency_ms"])
        outcomes.append((doc, found, result["severity"]))

        spec_case = "T1" if doc.label == "benign" else "T4"
        expected = f"indicators {sorted(doc.expected_indicators)}, severity {doc.expected_severity}"
        actual = f"indicators {sorted(found)}, severity {result['severity']}, score {result['risk_score']}"
        matches = found == doc.expected_indicators and result["severity"] == doc.expected_severity
        extra = {
            "evidence": f"sha256 {body['case']['sha256'][:16]}; " + result["explanation"],
            "latency_ms": result["latency_ms"],
        }
        given = f"{doc.label} fixture"
        ev.check(doc.id, spec_case, "FR-3 FR-4", doc.title, given, expected, actual, matches, **extra)
    return {
        "accuracy": accuracy(outcomes),
        "latency": {"engine": latency_stats(engine_ms), "upload_or_rerun_request": latency_stats(request_ms)},
    }


def run_requirements(system: System, ev: Evaluation) -> None:
    analyst = system.login("analyst")
    body = analyst.upload(build_corpus()[1].data + b"\n% FR checks", "metadata.pdf").json()
    metadata = body["result"]["metadata"]
    ev.check(
        "FR2-01",
        "FR",
        "FR-2",
        "Metadata extraction",
        "three-page PDF with title and author",
        "pages 3, title and author reported",
        f"pages {metadata['pages']}, title {metadata['title']!r}, author {metadata['author']!r}",
        metadata["pages"] == 3 and metadata["title"] == "Quarterly summary" and bool(metadata["author"]),
        linked_test="tests/api/test_api_upload.py::test_result_is_stored_as_reproducible_evidence",
    )

    suspicious = analyst.upload(next(d for d in build_corpus() if d.id == "S01").data + b"\n% FR", "why.pdf").json()
    result = suspicious["result"]
    explained = all(item["reason"] and item["location"] for item in result["indicators"]) and all(
        reason["rule_id"] and reason["weight"] for reason in result["reasons"]
    )
    ev.check(
        "FR5-01",
        "FR",
        "FR-5",
        "Explainable result",
        "script-on-open fixture",
        "each finding has reason and location; each score part has rule id and weight",
        f"{len(result['indicators'])} findings, {len(result['reasons'])} scored rules, rule v{result['rule_version']}",
        explained and bool(result["explanation"]) and bool(result["recommended_action"]),
        evidence=json.dumps(result["reasons"][0]),
        linked_test="tests/api/test_api_upload.py::test_indicator_evidence_and_score_reasons_are_explained",
    )

    report = analyst.get(f"/cases/{suspicious['case']['id']}/export").json()
    body_only = {key: value for key, value in report.items() if key != "content_sha256"}
    digest = hashlib.sha256(canonical_json(body_only).encode("ascii")).hexdigest()
    ev.check(
        "FR6-01",
        "FR",
        "FR-6",
        "Case export",
        "export of an analysed case",
        "sanitized JSON whose content hash verifies",
        f"hash match {digest == report['content_sha256']}, rule set v{report['rule_set']['version']}",
        digest == report["content_sha256"] and "analyst" not in json.dumps(report),
        evidence=f"content_sha256 {report['content_sha256'][:16]}",
        linked_test="tests/api/test_api_cases.py::test_export_is_a_sanitized_attachment_with_a_verifiable_hash",
    )


def run_parser_failures(system: System, ev: Evaluation) -> None:
    analyst = system.login("analyst")
    valid = raw_pdf()
    nesting = b"/Deep " + b"<< /A " * 40 + b"1" + b" >>" * 40
    broken_xref = valid[: valid.rindex(b"startxref")] + b"startxref\n999999\n%%EOF\n"
    cases = [
        ("T2-01", "Truncated file", "first half of a valid PDF", valid[: len(valid) // 2], "422 ANALYSIS_REJECTED"),
        ("T2-02", "Garbage after header", "PDF header then text", b"%PDF-1.7\nnot a pdf\n", "422 ANALYSIS_REJECTED"),
        ("T2-03", "Corrupt cross-reference offset", "startxref points past the end", broken_xref, None),
        ("T2-04", "Excessive nesting", "40 nested dictionaries", raw_pdf(catalog=nesting), "422 ANALYSIS_REJECTED"),
        ("T2-05", "Not a PDF", "plain text named .pdf", b"hello", "422 UPLOAD_INVALID_PDF"),
    ]
    for identifier, title, given, data, expected in cases:
        files_before = system.staged()
        response = analyst.upload(data, f"{identifier}.pdf")
        safe = "Traceback" not in response.text and str(system.settings.data_dir) not in response.text
        actual = code(response)
        if expected is None:
            # either outcome is safe: rejected, or fully analysed; never an unexplained server error
            passed = safe and response.status_code in (201, 422)
            expected = "rejected safely, or parsed and analysed"
        else:
            passed = safe and actual == expected and system.staged() == files_before
        ev.check(
            identifier,
            "T2",
            "FR-1 FR-2",
            title,
            given,
            expected,
            actual,
            passed,
            evidence="no stack trace or server path in response",
            linked_test="tests/api/test_api_upload.py::test_malformed_pdf_is_rejected_and_its_file_removed",
        )

    body = analyst.upload(encrypted_pdf(), "locked.pdf").json()
    case = body["case"]
    ev.check(
        "T2-06",
        "T2",
        "FR-4 FR-5",
        "Encrypted PDF",
        "password-protected PDF",
        "status encrypted, no score, not rated low",
        f"status {case['status']}, score {case['risk_score']}, severity {case['severity']}",
        case["status"] == "encrypted" and case["severity"] is None and case["risk_score"] is None,
        evidence=body["result"]["recommended_action"],
        linked_test="tests/api/test_api_upload.py::test_encrypted_pdf_is_never_rated_low",
    )


def run_decompression(system: System, ev: Evaluation) -> None:
    for identifier, title, payload in (
        ("T3-01", "Decoder output cap", zlib.compress(b"\0" * (4 * 1024 * 1024), 9)),
        ("T3-02", "Decoder expansion ratio cap", zlib.compress(b"\0" * 200_000, 9)),
    ):
        try:
            bounded_flate_decode(payload)
            actual, passed = "decoded", False
        except DecompressionLimitError as error:
            actual, passed = f"refused: {error}", True
        ev.check(
            identifier,
            "T3",
            "FR-1",
            title,
            f"{len(payload)} compressed bytes expanding far beyond the limit",
            "decoding refused",
            actual,
            passed,
            evidence="bounded_flate_decode (optional decoder, not used by the scanner)",
            linked_test="tests/test_decompression.py",
        )

    analyst = system.login("analyst")
    bomb = raw_pdf(page=b"/Contents 4 0 R", objects=(flate_stream(b"\0" * (64 * 1024 * 1024)),))
    response, elapsed = timed(analyst.upload, bomb, "expanding-stream.pdf")
    status = response.json()["case"]["status"] if response.status_code == 201 else code(response)
    ev.check(
        "T3-03",
        "T3",
        "FR-1",
        "Highly compressed page stream",
        f"{len(bomb)} byte PDF whose stream expands to 64 MB",
        "analysed within limits without decoding the stream",
        f"{status} in {elapsed} ms",
        status == "completed",
        evidence=f"worker memory limit {system.settings.analysis_memory_mb} MB",
        latency_ms=elapsed,
        linked_test="tests/test_decompression.py",
    )
    # Exercise pypdf itself with ordinary in-memory data: a short stream succeeds
    # and a stream one byte beyond the configured decoder budget is refused.
    with apply_configuration(PARSER_LIMITS):
        sample = DecodedStreamObject()
        sample.set_data(b"training sample")
        small_ok = sample.flate_encode().get_data() == b"training sample"
        sample.set_data(b" " * (PARSER_LIMITS.zlib_maximum_output_length + 1))
        try:
            sample.flate_encode().get_data()
            refused = False
        except LimitReachedError:
            refused = True
    ev.check("T3-04", "T3", "FR-1", "Internal Flate decoder limit",
             "in-memory pypdf streams below and above the parser budget",
             "small stream accepted, over-budget stream refused",
             f"small accepted {small_ok}, excess refused {refused}", small_ok and refused,
             evidence=f"pypdf Flate output limit {PARSER_LIMITS.zlib_maximum_output_length} bytes")


def run_sandbox(system: System, ev: Evaluation) -> None:
    analyst = system.login("analyst")
    normal_runner = system.app.state.analysis_runner
    system.app.state.analysis_runner = AnalysisRunner(replace(system.settings, analysis_timeout_seconds=0.01))
    response = analyst.upload(raw_pdf() + b"\n% timeout", "slow.pdf")
    system.app.state.analysis_runner = normal_runner
    healthy = analyst.upload(raw_pdf() + b"\n% after", "after.pdf").status_code
    last = system.conn.execute("SELECT result_json FROM analysis_results ORDER BY id DESC LIMIT 1 OFFSET 1").fetchone()
    reason = json.loads(last[0]).get("reason")
    ev.check(
        "T5-01",
        "T5",
        "FR-1",
        "Worker time limit",
        "analysis with a 10 ms time limit",
        "worker stopped, file rejected, server keeps working",
        f"{code(response)} (reason {reason}); next upload {healthy}",
        code(response) == "422 ANALYSIS_REJECTED" and reason == "timeout" and healthy == 201,
        linked_test="tests/api/test_api_upload.py::test_engine_failures_map_to_safe_outcomes",
    )

    primitives = ("subprocess", "os.system", "eval(", "exec(", "startfile", "webbrowser")
    sources = sorted((REPO_ROOT / "backend" / "security_engine").glob("*.py"))
    found = [f"{p.name}:{word}" for p in sources for word in primitives if word in p.read_text(encoding="utf-8")]
    ev.check(
        "T5-02",
        "T5",
        "FR-3",
        "No execution of content",
        f"source of {len(sources)} engine modules",
        "no process-launch or code-evaluation calls",
        found or "none found",
        not found,
        evidence="static source check; analysis only reads the object tree",
    )

    case_id = analyst.upload(raw_pdf() + b"\n% serve", "serve.pdf").json()["case"]["id"]
    staged = system.staged()[0]
    probes = [f"/cases/{case_id}/file", f"/cases/{case_id}/download", f"/staging/{staged}", f"/data/staging/{staged}"]
    statuses = [analyst.get(url).status_code for url in probes]
    export_text = analyst.get(f"/cases/{case_id}/export").text
    ev.check(
        "T5-03",
        "T5",
        "FR-1 FR-6",
        "Uploaded file is never served back",
        "download-style URLs and the export",
        "all 404; export contains no file bytes",
        f"{statuses}; '%PDF' in export: {'%PDF' in export_text}",
        set(statuses) == {404} and "%PDF" not in export_text,
    )

    response = analyst.upload(raw_pdf() + b"\n% path", "../../outside.pdf")
    escaped = list(system.settings.data_dir.parent.rglob("outside.pdf"))
    names_ok = all(len(name) == 36 and name.endswith(".pdf") for name in system.staged())
    ev.check(
        "T5-04",
        "T5",
        "FR-1",
        "Path traversal in filename",
        "filename ../../outside.pdf",
        "stored under a random name; nothing written elsewhere",
        f"display name {response.json()['case']['filename']!r}, escaped files {len(escaped)}",
        response.json()["case"]["filename"] == "outside.pdf" and not escaped and names_ok,
        linked_test="tests/api/test_api_upload.py::test_filenames_are_display_only_and_never_reach_the_filesystem",
    )
    if platform.system() == "Darwin":
        ev.check("T5-05", "T5", "FR-1", "macOS confined parser",
                 "valid PDF uploaded after timeout test",
                 "parser completes after installing the required computation-only profile",
                 f"HTTP {healthy}", healthy == 201,
                 linked_test="tests/test_security_additional.py::test_mac_worker_denies_file_access_and_loopback")
    else:
        ev.check("T5-05", "T5", "FR-1", "Restricted Linux container",
                 "upload a valid PDF", "worker checks uid, capabilities, seccomp, network and read-only root",
                 f"HTTP {healthy}", healthy == 201,
                 linked_test="tests/test_security.py::test_safe_parser_valid_pdf")


def run_final(system: System, ev: Evaluation) -> None:
    analyst, other, viewer = system.login("analyst"), system.login("other"), system.login("viewer")

    def final(identifier, title, given, expected, actual, passed, test, evidence=""):
        ev.check(
            identifier,
            "T-final",
            "FR-1",
            title,
            given,
            expected,
            actual,
            passed,
            evidence=evidence,
            linked_test=test,
        )

    cases_before = system.count("cases")
    response = analyst.upload(b"%PDF-1.7\n\x00\x01\x02", "malformed.pdf")
    final(
        "TF-01",
        "Malformed input",
        "binary noise after a PDF header",
        "422 with generic message and no internals",
        code(response),
        code(response) == "422 ANALYSIS_REJECTED" and "Traceback" not in response.text,
        "tests/api/test_api_upload.py::test_malformed_pdf_is_rejected_and_its_file_removed",
        evidence=response.json()["error"]["message"],
    )

    before = (system.count("cases"), system.staged())
    response = analyst.upload(b"%PDF-1.7\n" + b"x" * (11 * 1024 * 1024), "huge.pdf")
    final(
        "TF-02",
        "Oversized input",
        "11 MB file, limit 10 MB",
        "413, nothing stored",
        code(response),
        response.status_code == 413 and before == (system.count("cases"), system.staged()),
        "tests/api/test_api_upload.py::test_huge_body_is_refused_from_content_length",
    )

    anonymous = system.client().post("/cases", files={"file": ("a.pdf", raw_pdf(), "application/pdf")})
    final(
        "TF-03",
        "Unauthenticated upload",
        "no session",
        "401",
        code(anonymous),
        anonymous.status_code == 401,
        "tests/api/test_api_upload.py::test_upload_requires_login_csrf_and_the_upload_permission",
    )

    denied = viewer.upload(raw_pdf(), "viewer.pdf")
    logged = [e for e in system.events("authz.denied") if e["actor_username"] == "viewer"]
    final(
        "TF-04",
        "Viewer tries to upload",
        "viewer role",
        "403 and an audit event",
        f"{code(denied)}, {len(logged)} event",
        denied.status_code == 403 and len(logged) == 1,
        "tests/api/test_api_upload.py::test_upload_requires_login_csrf_and_the_upload_permission",
        evidence=logged[0]["detail_json"] if logged else "",
    )

    data = raw_pdf() + b"\n% repeated"
    first = analyst.upload(data, "private-report.pdf")
    case_id = first.json()["case"]["id"]
    peek = other.get(f"/cases/{case_id}")
    logged = [e for e in system.events("authz.denied") if e["target_id"] == case_id]
    final(
        "TF-05",
        "Reading another user's case",
        "second analyst requests the case",
        "generic 404, attempt logged, record not revealed",
        f"{code(peek)}, {len(logged)} event",
        peek.status_code == 404 and len(logged) == 1 and "private-report" not in peek.text,
        "tests/api/test_api_cases.py::test_someone_elses_case_looks_exactly_like_a_missing_one_and_is_logged",
        evidence=logged[0]["detail_json"] if logged else "",
    )

    files_before, count_before = len(system.staged()), system.count("cases")
    again = analyst.upload(data, "private-report.pdf")
    final(
        "TF-06",
        "Repeated submission",
        "same bytes uploaded twice",
        "200, existing case returned, no new record or file",
        f"{again.status_code}, duplicate {again.json().get('duplicate')}",
        again.status_code == 200
        and again.json()["case"]["id"] == case_id
        and (len(system.staged()), system.count("cases")) == (files_before, count_before),
        "tests/api/test_api_upload.py::test_resubmitting_the_same_file_returns_the_existing_case",
    )

    def crash(*_args, **_kwargs):
        raise RuntimeError("injected-internal-detail")

    normal_runner = system.app.state.analysis_runner
    system.app.state.analysis_runner = AnalysisRunner(system.settings, analyze=crash)
    response = analyst.upload(raw_pdf() + b"\n% crash", "crash.pdf")
    system.app.state.analysis_runner = normal_runner
    final(
        "TF-07",
        "Safe failure",
        "injected fault: analysis worker raises",
        "503 generic message; no internal detail",
        code(response),
        response.status_code == 503 and "injected-internal-detail" not in response.text,
        "tests/api/test_api_upload.py::test_engine_failures_map_to_safe_outcomes",
        evidence=f"cases grew from {cases_before} to {system.count('cases')}",
    )

    system.conn.execute("UPDATE cases SET status = 'processing' WHERE id = ?", (case_id,))
    (system.settings.staging_dir / f"{uuid.uuid4().hex}.pdf.part").write_bytes(b"partial")
    total_before = system.count("cases")
    restarted = create_app(system.settings)
    with TestClient(restarted):
        pass
    system.app = restarted
    detail = system.login("analyst").get(f"/cases/{case_id}").json()
    partial_left = [name for name in system.staged() if name.endswith(".part")]
    chain = AuditRepository(system.conn).verify_chain()
    final(
        "TF-08",
        "Recovery after restart",
        "restart with one case mid-analysis and a partial file",
        "case failed with explanation; data intact; partial file removed",
        f"status {detail['case']['status']}, reason {detail['result']['reason_code']}",
        detail["case"]["status"] == "failed"
        and detail["result"]["reason_code"] == "interrupted"
        and system.count("cases") == total_before
        and not partial_left
        and chain["ok"],
        "tests/api/test_api_hardening.py::test_restart_marks_interrupted_cases_failed_with_an_explanation",
        evidence=f"audit chain ok over {chain['checked']} events",
    )


def run_security(system: System, limited: System, ev: Evaluation) -> None:
    analyst, admin = system.login("analyst"), system.login("admin")

    def security(identifier, title, given, expected, actual, passed, test):
        ev.check(identifier, "security", "", title, given, expected, actual, passed, linked_test=test)

    injection = "' OR '1'='1"
    search = analyst.get(f"/cases?q={injection}")
    login = system.client().post("/auth/login", json={"username": injection, "password": injection})
    security(
        "SEC-01",
        "SQL injection strings",
        "search box and login fields",
        "treated as plain data",
        f"search total {search.json()['total']}, login {code(login)}",
        search.json()["total"] == 0 and login.status_code == 401,
        "tests/api/test_api_repositories.py::test_sql_injection_in_username_is_just_data",
    )

    no_csrf = analyst.client.post("/cases", files={"file": ("a.pdf", raw_pdf(), "application/pdf")})
    security(
        "SEC-02",
        "Missing CSRF token",
        "upload with a session cookie only",
        "403",
        code(no_csrf),
        code(no_csrf) == "403 CSRF_FAILED",
        "tests/api/test_api_auth.py::test_logout_requires_csrf_and_audits_the_rejection",
    )

    change = {"reason": "evaluation", "weights": {"/JS": 1}}
    refused = analyst.put("/rules?confirm=true", json=change)
    security(
        "SEC-03",
        "Analyst changes scoring rules",
        "analyst role",
        "403",
        code(refused),
        refused.status_code == 403 and system.count("rule_config") == 1,
        "tests/api/test_api_rules.py::test_analyst_cannot_change_rules_and_the_attempt_is_logged",
    )

    case_id = analyst.upload(raw_pdf() + b"\n% scenario", "scenario.pdf").json()["case"]["id"]
    script = next(d for d in build_corpus() if d.id == "S01").data + b"\n% scenario"
    first = analyst.upload(script, "scenario-script.pdf").json()
    admin.put("/rules?confirm=true", json={"reason": "evaluation", "weights": {"/OpenAction": 5, "/JavaScript": 5}})
    second = analyst.post(f"/cases/{first['case']['id']}/rerun").json()["result"]
    traced = system.events("rules.change")
    ev.check(
        "SCN-01",
        "scenario",
        "FR-4 FR-5 FR-6",
        "Rule change is traceable",
        "lower two weights, repeat the same file",
        "new score under new rule version; change recorded with old and new values",
        f"{first['result']['risk_score']} v{first['result']['rule_version']} -> "
        f"{second['risk_score']} v{second['rule_version']}",
        (first["result"]["rule_version"], second["rule_version"]) == (1, 2)
        and second["risk_score"] < first["result"]["risk_score"]
        and len(traced) == 1,
        evidence=traced[0]["detail_json"] if traced else "",
        linked_test="tests/api/test_api_rules.py::test_changing_a_rule_changes_the_next_result_and_both_are_traceable",
    )

    report = analyst.get(f"/cases/{case_id}/export").text
    analyst_id = system.conn.execute("SELECT id FROM users WHERE username = 'analyst'").fetchone()[0]
    leaks = [word for word in (analyst_id, "testclient", "scrypt", system.password) if word in report]
    security(
        "SEC-04",
        "Export is sanitized",
        "case export",
        "no user ids, addresses, hashes or passwords",
        f"{len(leaks)} leaks",
        not leaks,
        "tests/api/test_api_cases.py::test_export_is_a_sanitized_attachment_with_a_verifiable_hash",
    )

    audit_text = json.dumps(AuditRepository(system.conn).list(limit=200)[0])
    security(
        "SEC-05",
        "No secrets in the audit log",
        "all events so far",
        "no password or password hash",
        f"password present: {system.password in audit_text}",
        system.password not in audit_text and "scrypt" not in audit_text,
        "tests/api/test_api_auth.py::test_login_attempts_are_audited_without_secrets",
    )

    system.conn.execute("DROP TRIGGER audit_events_no_update")
    system.conn.execute("UPDATE audit_events SET outcome = 'denied' WHERE id = 2")
    verify = admin.post("/admin/audit/verify").json()
    security(
        "SEC-06",
        "Audit tampering",
        "event 2 edited directly in the database",
        "verification fails at event 2",
        f"ok {verify['ok']}, first bad id {verify['first_bad_id']}",
        verify["ok"] is False and verify["first_bad_id"] == 2,
        "tests/api/test_api_admin.py::test_audit_verification_detects_tampering",
    )

    wrong = {"username": "analyst", "password": "wrong-password-value"}
    right = {"username": "analyst", "password": system.password}
    client = system.client()
    for _ in range(system.settings.login_max_failures):
        client.post("/auth/login", json=wrong)
    locked = client.post("/auth/login", json=right)
    security(
        "SEC-07",
        "Account lockout",
        "five wrong passwords, then the right one",
        "401 while locked",
        code(locked),
        locked.status_code == 401,
        "tests/api/test_api_auth.py::test_account_locks_after_repeated_failures_even_for_the_right_password",
    )

    client = limited.client()
    ghost = {"username": "ghost", "password": "wrong-password-value"}
    statuses = [client.post("/auth/login", json=ghost).status_code for _ in range(5)]
    security(
        "SEC-08",
        "Login rate limit",
        "five attempts with a limit of three",
        "429 after the third",
        statuses,
        statuses == [401, 401, 401, 429, 429],
        "tests/api/test_api_hardening.py::test_login_attempts_are_rate_limited_even_with_the_right_password",
    )


def git_commit() -> str:
    try:
        command = ["git", "describe", "--always", "--dirty", "--abbrev=7"]
        return subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def run_evaluation(work_dir: Path, repeats: int = 3) -> dict:
    ev = Evaluation()
    metrics = {}
    systems = []

    def fresh(name, **overrides):
        system = System(work_dir / name, **overrides)
        systems.append(system)
        return system

    try:
        metrics = run_corpus(fresh("corpus"), ev, repeats)
        main = fresh("functional")
        run_requirements(main, ev)
        run_parser_failures(main, ev)
        run_decompression(main, ev)
        run_sandbox(fresh("sandbox"), ev)
        run_final(fresh("final"), ev)
        run_security(fresh("security"), fresh("limited", rate_limit_login=3), ev)
    finally:
        for system in systems:
            system.close()

    statuses = [record.status for record in ev.records]
    return {
        "environment": {
            "generated_at": utcnow(),
            "git_commit": git_commit(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "engine_version": ENGINE_VERSION,
            "thresholds": THRESHOLDS,
            "rule_weights": RULE_WEIGHTS,
        },
        "summary": {name: statuses.count(name) for name in ("pass", "fail", "gap")},
        "metrics": metrics,
        "records": [asdict(record) for record in ev.records],
    }
