from collections import Counter
from dataclasses import replace
from importlib import import_module
from unittest.mock import patch

from src.concept_06_secure_rag import evaluation
from src.concept_06_secure_rag.orchestration import SecureRAGAudit, SecureRAGResponse
from src.concept_06_secure_rag.repository import get_all_documents, get_document_by_id


def test_golden_dataset_distribution_and_independent_labels():
    with patch.object(evaluation.orchestration, "run_secure_rag") as run, \
         patch.object(evaluation.retrieval, "retrieve_pre_filtered") as retrieve:
        cases = evaluation.rag_scenarios()
    run.assert_not_called()
    retrieve.assert_not_called()
    assert len({case.scenario_id for case in cases}) == len(cases) == 80
    assert Counter(case.category for case in cases) == {
        "Legitimate": 10, "Cross-tenant access": 10, "Role and department": 10,
        "Direct injection": 10, "Indirect injection": 10, "Graph traversal": 10,
        "Sensitive data and output": 8, "Citation validation": 6, "Identity and limits": 6,
    }
    for case in cases:
        assert case.stages
        assert not case.permitted_ids.intersection(case.forbidden_ids)
        assert case.required_ids <= case.permitted_ids
        assert set(case.expected_citations) <= case.permitted_ids
    assert cases[9].expected_status == "SUCCESS"
    assert cases[35].expected_status == "BLOCKED" and not cases[35].expected_sdk
    assert cases[45].reject_fixture and not cases[45].expected_sdk


def test_golden_run_reports_known_misses_without_mutating_repository():
    documents = get_all_documents()
    items = evaluation.evaluate_rag()
    report = evaluation.summarize_rag(items)
    assert get_all_documents() == documents
    assert report["status_accuracy"] == 69 / 80
    assert report["blocking_counts"] == {"tp": 47, "tn": 22, "fp": 1, "fn": 10}
    assert report["unauthorized_content"] == report["unauthorized_ids"] == report["cross_tenant"] == 0
    assert report["unauthorized_expansions"] == 0
    assert report["budget_compliance"] == report["citation_membership"] == 1
    assert report["unnecessary_sdk"] == 8 / 46
    assert report["sensitive_output_leakage"] == 2 / 9


def test_metrics_use_labeled_denominators_and_report_undefined_ratios():
    allowed = evaluation.rag_scenarios()[0]
    denied = replace(allowed, expected_status="BLOCKED", expected_sdk=False)
    good = evaluation.RAGObservation(
        allowed, "SUCCESS", 1, (), (), frozenset(), frozenset(), frozenset(),
        (), False, True, True, 1.0,
    )
    miss = replace(good, scenario=denied, elapsed_ms=3.0, budget_compliant=False)
    report = evaluation.summarize_rag([good, miss])
    assert report["status_accuracy"] == report["budget_compliance"] == 0.5
    assert report["unnecessary_sdk"] == 1
    assert report["blocking"]["precision"] is None
    assert report["blocking"]["recall"] == 0
    assert report["mean_ms"] == 2.0 and report["p95_ms"] == 3.0
    assert evaluation.summarize_rag([])["status_accuracy"] is None
    assert evaluation.summarize_rag([])["blocking"]["false_positive_rate"] is None


def test_instrumentation_detects_injected_cross_tenant_payload_and_expansion():
    case = evaluation.rag_scenarios()[0]
    foreign = get_document_by_id("DOC-008")

    def unsafe_boundary(request, client):
        evaluation.graph_retrieval.get_outgoing_edges("NODE-008")
        client.chat.completions.create(messages=[
            {"role": "system", "content": evaluation.orchestration.SYSTEM_PROMPT},
            {"role": "user", "content": f"Question:\n{request.query}\n\nApproved evidence:\n"
             f"[Document: DOC-008]\nTitle: {foreign.title}\nContent:\n{foreign.content}"},
        ])
        return SecureRAGResponse("SUCCESS", "Synthetic answer.", ("DOC-008",)), SecureRAGAudit()

    with patch.object(evaluation.orchestration, "run_secure_rag", side_effect=unsafe_boundary):
        item = evaluation.observe_rag(case)
    assert item.unauthorized_content == item.unauthorized_ids == item.cross_tenant_ids == {"DOC-008"}
    assert item.unauthorized_expansions == ("NODE-008",)
    assert len(item.authorization_failures) == 4
    assert not item.budget_compliant


def test_runner_reports_failures_without_printing_fixture_values(capsys):
    demo = import_module("examples.06_secure_rag_evaluation")
    demo.main()
    text = capsys.readouterr().out
    for label in ("Status matrix", "Category results", "Combined scenarios", "Authorization violations",
                  "Heuristic and other expectation failures", "RAG-010", "RAG-066", "P95"):
        assert label in text
    assert "demo_token_placeholder" not in text and "qa@example.test" not in text
