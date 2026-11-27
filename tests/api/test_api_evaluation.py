import csv

import pytest

from backend.app.config import REPO_ROOT
from evaluation.__main__ import write_reports
from evaluation.runner import run_evaluation

KNOWN_GAPS = {"I04", "S07", "T3-LIM", "T5-LIM"}


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    return run_evaluation(tmp_path_factory.mktemp("evaluation"), repeats=0)


def test_no_evaluation_case_fails(results):
    assert [(r["id"], r["actual"]) for r in results["records"] if r["status"] == "fail"] == []


def test_known_gaps_are_exactly_the_documented_ones(results):
    assert {r["id"] for r in results["records"] if r["status"] == "gap"} == KNOWN_GAPS


def test_every_spec_case_and_requirement_is_covered(results):
    records = results["records"]
    assert {"T1", "T2", "T3", "T4", "T5", "T-final"} <= {r["spec_case"] for r in records}
    requirements = {item for r in records for item in r["requirements"].split()}
    assert {f"FR-{number}" for number in range(1, 7)} <= requirements


def test_every_record_states_input_expected_and_actual(results):
    assert all(r["input"] and r["expected"] and r["actual"] for r in results["records"])
    assert len({r["id"] for r in results["records"]}) == len(results["records"])


def test_linked_tests_exist(results):
    for link in {r["linked_test"] for r in results["records"] if r["linked_test"]}:
        filename, _, name = link.partition("::")
        source = (REPO_ROOT / filename).read_text(encoding="utf-8")
        assert not name or f"def {name}(" in source, link


def test_metrics_include_errors_coverage_and_latency(results):
    accuracy, latency = results["metrics"]["accuracy"], results["metrics"]["latency"]
    # the two documented detector gaps must show up as misses, not be averaged away
    assert accuracy["indicator_level"]["false_negatives"] == 1
    assert accuracy["document_level"]["false_negatives"] == 1
    assert accuracy["indicator_level"]["false_positives"] == accuracy["document_level"]["false_positives"] == 0
    assert accuracy["rule_coverage"] == "8/8"
    assert latency["engine"]["count"] == accuracy["documents"] and latency["engine"]["p95_ms"] > 0


def test_reports_are_written_as_json_and_csv(results, tmp_path):
    write_reports(results, tmp_path)
    with (tmp_path / "evaluation_results.csv").open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == len(results["records"]) and (tmp_path / "evaluation_results.json").is_file()
