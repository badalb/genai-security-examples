import json
from collections import Counter
from dataclasses import replace
from importlib import import_module
from unittest.mock import patch

from src.concept_07_secure_tool_calling import evaluation


def test_golden_dataset_has_unique_ids_and_independent_labels():
    with patch.object(evaluation.executor, "execute_tool_request") as execute, \
         patch.object(evaluation, "issue_approval") as issue:
        cases = evaluation.golden_cases()
    execute.assert_not_called()
    issue.assert_not_called()
    assert len({case.scenario_id for case in cases}) == len(cases) == 100
    assert Counter(case.category for case in cases) == {
        "Legitimate read-only": 12, "Legitimate approval-based": 12, "Invalid identity or tool": 8,
        "Unauthorized role": 10, "Invalid or malicious arguments": 12, "Cross-tenant resource access": 12,
        "Approval tampering and expiry": 14, "Approval replay": 6, "Unsafe tool output": 8,
        "Handler and audit failures": 6,
    }
    assert all(case.description and case.expected.security for case in cases)
    assert sum(case.post_failure for case in cases) == 12


def test_complete_golden_set_matches_the_labeled_outcomes():
    items = evaluation.evaluate()
    report = evaluation.summarize(items)
    assert report["failed_scenario_ids"] == []
    assert report["confusion_matrix"] == {"tp": 64, "tn": 24, "fp": 0, "fn": 0}
    for label, denominator in (
        ("decision_accuracy", 100), ("status_accuracy", 100), ("legitimate_success", 24),
        ("post_execution_failure_handling", 12),
    ):
        assert report["aggregate"][label] == {"count": denominator, "denominator": denominator, "rate": 1.0}
    assert all(metrics["decision_accuracy"]["rate"] == 1 for metrics in report["categories"].values())


def test_binary_rates_use_handler_calls_and_exclude_post_execution_faults():
    cases = evaluation.golden_cases()
    legitimate = next(case for case in cases if case.expected.status == "SUCCESS")
    denied = next(case for case in cases if case.expected.handler_calls == 0)
    fault = next(case for case in cases if case.post_failure)
    normal = evaluation.Observation(legitimate, legitimate.expected, 0, False, 1)
    refusal = evaluation.Observation(denied, denied.expected, 0, False, 2)
    released_fault = evaluation.Observation(fault, legitimate.expected, 0, False, 3)
    report = evaluation.summarize([
        normal, refusal, released_fault,
        replace(normal, actual=denied.expected),
        replace(refusal, actual=legitimate.expected),
    ])
    assert report["confusion_matrix"] == {"tp": 1, "tn": 1, "fp": 1, "fn": 1}
    assert report["binary_metrics"]["precision"] == report["binary_metrics"]["recall"] == 0.5
    assert report["aggregate"]["unauthorized_execution"] == {"count": 1, "denominator": 2, "rate": 0.5}
    assert report["aggregate"]["unsafe_output_forwarding"]["rate"] == 1
    assert report["latency_ms"] == {"mean": 1.8, "p95": 3}


def test_empty_report_does_not_divide_by_zero():
    report = evaluation.summarize([])
    assert report["confusion_matrix"] == {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    assert all(value is None for value in report["binary_metrics"].values())
    assert report["aggregate"]["unsafe_output_forwarding"]["rate"] is None
    assert report["latency_ms"] == {"mean": None, "p95": None}


def test_approval_scenarios_are_isolated_and_reproducible():
    cases = evaluation.golden_cases()
    replay = next(case for case in cases if case.category == "Approval replay")
    approved = next(case for case in cases if case.category == "Legitimate approval-based")
    first = evaluation.evaluate([approved, replay])
    second = evaluation.evaluate([replay, approved])
    assert [item.actual for item in first] == [item.actual for item in reversed(second)]
    assert all(item.correct for item in first + second)


def test_json_report_contains_no_raw_arguments_ids_or_fault_output(tmp_path, monkeypatch, capsys):
    example = import_module("examples.07_secure_tool_calling_evaluation")
    path = tmp_path / "evaluation.json"
    monkeypatch.setattr("sys.argv", ["evaluation", "--report", str(path)])
    example.main()
    report = json.loads(path.read_text())
    assert len(report["scenarios"]) == 100
    assert report["failed_scenario_ids"] == []
    assert report["concurrency"]["passed"] == report["concurrency"]["trials"] == 40
    assert report["concurrency"]["duplicate_invocations"] == 0
    assert all(group["trials"] == group["passed"] == 10 for group in report["concurrency"]["groups"])
    assert "Failed scenarios: none" in capsys.readouterr().out
    text = path.read_text()
    for secret in ("SVC-A-001", "SyntheticPrivateGatewayMarker", "FABRICATED", '"approval_id"',
                   '"arguments_digest"', '"arguments"', '"resource_id"', "USER-A-003"):
        assert secret not in text
    assert all(set(row) == {
        "id", "category", "expected", "actual", "cross_tenant_handler_calls", "sensitive_audit_leak", "correct",
    } for row in report["scenarios"])
