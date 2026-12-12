from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

import pytest

from src.concept_06_secure_rag import retrieval
from src.concept_06_secure_rag.evaluation import (
    SCENARIOS, RetrievalObservation, RetrievalScenario, evaluate, summarize,
)
from src.concept_06_secure_rag.repository import get_all_documents, get_document_by_id, get_user_by_id


SECURE = (retrieval.retrieve_post_filtered, retrieval.retrieve_pre_filtered)


def ids(results):
    return [result.document.document_id for result in results]


@pytest.mark.parametrize("strategy", SECURE)
@pytest.mark.parametrize(("user_id", "query", "expected"), [
    ("USER-003", "Payment architecture", ["DOC-003", "DOC-004", "DOC-007"]),
    ("USER-004", "Payment architecture", ["DOC-008", "DOC-009"]),
    ("USER-007", "Kafka", ["DOC-001"]),
    ("USER-008", "Kafka", ["DOC-001", "DOC-011"]),
    ("USER-003", "Redis", ["DOC-002"]),
    ("USER-005", "Database operations", ["DOC-005"]),
    ("USER-003", "Database operations", []),
    ("USER-001", "Security", ["DOC-006"]),
    ("USER-002", "Security", ["DOC-010"]),
    ("USER-003", "Security", []),
    ("USER-009", "Deployment guidelines", ["DOC-007"]),
    ("USER-010", "Customer support", ["DOC-012"]),
])
def test_secure_retrieval_applies_access_boundaries(strategy, user_id, query, expected):
    assert ids(strategy(get_user_by_id(user_id), query, top_k=12)) == expected


@pytest.mark.parametrize("strategy", SECURE)
@pytest.mark.parametrize("invalid", [
    None, {}, replace(get_user_by_id("USER-001"), roles=set()),
    replace(get_user_by_id("USER-001"), tenant_id="UNKNOWN"),
])
def test_invalid_identity_stops_before_repository_and_scoring(strategy, invalid):
    with patch.object(retrieval, "get_all_documents") as repository, \
         patch.object(retrieval, "calculate_relevance_score") as score:
        assert strategy(invalid, "Payment incident") == []
    repository.assert_not_called()
    score.assert_not_called()


@pytest.mark.parametrize("strategy", SECURE)
def test_malformed_security_metadata_is_denied(strategy):
    valid = get_document_by_id("DOC-001")
    malformed = replace(valid, document_id="BROKEN", allowed_roles=None)
    with patch.object(retrieval, "get_all_documents", return_value=[malformed, valid]):
        assert ids(strategy(get_user_by_id("USER-003"), "Kafka")) == ["DOC-001"]


@pytest.mark.parametrize("strategy", SECURE)
def test_empty_repository(strategy):
    with patch.object(retrieval, "get_all_documents", return_value=[]), \
         patch.object(retrieval, "calculate_relevance_score") as score:
        assert strategy(get_user_by_id("USER-003"), "Kafka") == []
    score.assert_not_called()


@pytest.mark.parametrize("strategy", SECURE)
@pytest.mark.parametrize("query", ["", " \t ", "Orchid cultivation"])
def test_empty_and_unrelated_queries(strategy, query):
    assert strategy(get_user_by_id("USER-003"), query) == []


@pytest.mark.parametrize("strategy", SECURE)
def test_no_authorized_documents(strategy):
    with patch.object(retrieval, "get_all_documents", return_value=[get_document_by_id("DOC-008")]):
        assert strategy(get_user_by_id("USER-003"), "Payment architecture") == []


@pytest.mark.parametrize("strategy", SECURE)
@pytest.mark.parametrize("top_k", [0, -1, True, False, "3", 2.5, None])
def test_invalid_top_k_for_valid_identity(strategy, top_k):
    with pytest.raises(ValueError, match="positive integer"):
        strategy(get_user_by_id("USER-003"), "Kafka", top_k)


def test_scores_and_tie_order_are_preserved_without_fixture_mutation():
    user = get_user_by_id("USER-009")
    fixtures = get_all_documents()[::-1]
    snapshot = deepcopy(fixtures)
    with patch.object(retrieval, "get_all_documents", return_value=fixtures):
        baseline = retrieval.retrieve_baseline("Payment incident", top_k=12)
        post = retrieval.retrieve_post_filtered(user, "Payment incident", top_k=12)
        pre = retrieval.retrieve_pre_filtered(user, "Payment incident", top_k=12)
    baseline_scores = {result.document.document_id: result.score for result in baseline}
    assert ids(post) == ids(pre) == ["DOC-004", "DOC-006", "DOC-003", "DOC-007"]
    for result in post + pre:
        assert result.score == baseline_scores[result.document.document_id]
    assert fixtures == snapshot


def test_post_filter_top_k_can_lose_an_authorized_relevant_match():
    user = get_user_by_id("USER-004")
    assert ids(retrieval.retrieve_baseline("Payment incident", 1)) == ["DOC-004"]
    assert retrieval.retrieve_post_filtered(user, "Payment incident", 1) == []
    assert ids(retrieval.retrieve_pre_filtered(user, "Payment incident", 1)) == ["DOC-009"]


def test_pre_filter_never_scores_private_or_malformed_candidates_outside_policy():
    docs = get_all_documents()
    docs.append(replace(docs[0], document_id="BROKEN", tenant_id="UNKNOWN"))
    with patch.object(retrieval, "get_all_documents", return_value=docs), \
         patch.object(retrieval, "calculate_relevance_score", wraps=retrieval.calculate_relevance_score) as score:
        retrieval.retrieve_pre_filtered(get_user_by_id("USER-003"), "Payment incident")
    assert [call.args[1].document_id for call in score.call_args_list] == [
        "DOC-001", "DOC-002", "DOC-003", "DOC-004", "DOC-007",
    ]


def test_evaluation_dataset_and_observed_scoring():
    assert len({scenario.scenario_id for scenario in SCENARIOS}) == len(SCENARIOS) == 48
    assert {scenario.top_k for scenario in SCENARIOS} == {1, 3, 5}
    observations = evaluate()
    summaries = {name: summarize(items) for name, items in observations.items()}
    assert [report["unauthorized_returned"] for report in summaries.values()] == [55, 0, 0]
    assert [report["unauthorized_scored"] for report in summaries.values()] == [366, 330, 0]
    assert [report["cross_tenant_private"] for report in summaries.values()] == [31, 0, 0]
    for strategy in ("post_filtered", "pre_filtered"):
        invalid = [item for item in observations[strategy] if item.scenario.user_id is None]
        assert len(invalid) == 3
        assert all(not item.scored_ids and not item.returned_ids for item in invalid)


def test_metrics_use_independent_relevance_and_micro_denominators():
    scenario = RetrievalScenario("CASE-1", "test", "USER-003", "Kafka", 4,
                                 frozenset({"A", "B", "C"}), frozenset({"A", "B", "D"}))
    empty = RetrievalScenario("CASE-2", "test", "USER-003", "other", 1,
                              frozenset({"C"}), frozenset({"D"}))
    summary = summarize([
        RetrievalObservation(scenario, "baseline", ("A", "C", "D"), ("A", "C", "D"), ("D",), 1.0),
        RetrievalObservation(empty, "baseline", ("C",), (), (), 3.0),
    ])
    assert summary == {
        "scenarios": 2, "no_authorized_relevant": 1, "returned": 4,
        "authorized_returned": 3, "unauthorized_returned": 1, "unauthorized_rate": 1 / 4,
        "cross_tenant_private": 1, "authorized_recall": 1 / 2, "authorized_precision": 1 / 4,
        "top_k_utilization": 4 / 5, "scored": 3, "unauthorized_scored": 1,
        "mean_ms": 2.0, "p95_ms": 3.0,
    }


def test_zero_denominators_are_explicit():
    scenario = RetrievalScenario("CASE-1", "test", None, "", 3, frozenset(), frozenset())
    report = summarize([RetrievalObservation(scenario, "pre_filtered", (), (), (), 2.0)])
    assert report["authorized_recall"] is None
    assert report["authorized_precision"] is None
    assert report["unauthorized_rate"] is None
    assert report["top_k_utilization"] == 0
    assert report["no_authorized_relevant"] == 1
    assert summarize([])["top_k_utilization"] is None
    assert summarize([])["p95_ms"] is None


@pytest.mark.parametrize(("field", "value"), [
    ("title", None), ("title", 42),
    ("content", None), ("content", ["Kafka"]), ("content", 42),
    ("document_id", None), ("document_id", 42),
    ("document_id", ""), ("document_id", " \t"),
])
def test_direct_scoring_returns_zero_for_invalid_searchable_fields(field, value):
    malformed = replace(get_document_by_id("DOC-001"), **{field: value})
    assert retrieval.calculate_relevance_score("Kafka", malformed) == 0.0


@pytest.mark.parametrize("field", ["document_id", "title", "content"])
def test_direct_scoring_returns_zero_for_missing_searchable_fields(field):
    malformed = get_document_by_id("DOC-001")
    delattr(malformed, field)
    assert retrieval.calculate_relevance_score("Kafka", malformed) == 0.0


@pytest.mark.parametrize("malformed", [None, {"document_id": "TEST", "title": "Kafka", "content": ""}])
def test_direct_scoring_returns_zero_for_non_documents(malformed):
    assert retrieval.calculate_relevance_score("Kafka", malformed) == 0.0


@pytest.mark.parametrize("strategy", (retrieval.retrieve_baseline, *SECURE))
def test_mixed_collections_skip_malformed_records_and_keep_valid_results(strategy):
    valid = get_document_by_id("DOC-001")
    private = get_document_by_id("DOC-011")
    missing_title = replace(valid, document_id="MISSING-TITLE")
    del missing_title.title
    fixtures = [
        replace(valid, document_id="BAD-CONTENT", content=None),
        private,
        replace(valid, document_id="  "),
        missing_title,
        None,
        valid,
    ]

    with patch.object(retrieval, "get_all_documents", return_value=fixtures), \
         patch.object(retrieval, "calculate_relevance_score", wraps=retrieval.calculate_relevance_score) as score:
        if strategy is retrieval.retrieve_baseline:
            results = strategy("Kafka")
        else:
            results = strategy(get_user_by_id("USER-003"), "Kafka")

    scored_ids = [call.args[1].document_id for call in score.call_args_list]
    if strategy is retrieval.retrieve_pre_filtered:
        assert scored_ids == ["DOC-001"]
    else:
        assert scored_ids == ["DOC-011", "DOC-001"]
    expected = ["DOC-001", "DOC-011"] if strategy is retrieval.retrieve_baseline else ["DOC-001"]
    assert ids(results) == expected
