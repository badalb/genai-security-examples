import pytest

from src.concept_06_secure_rag.models import PUBLIC, TENANT_A, TENANT_B, Document
from src.concept_06_secure_rag.repository import get_all_documents, get_document_by_id
from src.concept_06_secure_rag.retrieval import (
    RetrievalResult,
    calculate_relevance_score,
    rank_documents,
    retrieve_baseline,
)


def document(document_id, title, content):
    return Document(document_id, title, content, None, PUBLIC, None)


@pytest.mark.parametrize(("query", "expected"), [
    ("Kafka", 1.0),
    ("offset", 0.5),
    (" KAFKA, OFFSET! ", 0.75),
    ("Kafka offset Kafka", 0.75),
    ("Kafka orchid", 0.5),
    ("orchid", 0.0),
    ("", 0.0),
    (" \t\n", 0.0),
    ("?!", 0.0),
])
def test_normalized_relevance_score(query, expected):
    doc = document("TEST-001", "Kafka fundamentals", "Kafka tracks the offset.")
    assert calculate_relevance_score(query, doc) == expected


def test_title_match_outranks_repeated_content_matches():
    content_hit = document("TEST-001", "Offsets", "Kafka Kafka Kafka")
    title_hit = document("TEST-002", "Kafka", "Track progress.")
    assert rank_documents("Kafka", [content_hit, title_hit]) == [
        RetrievalResult(title_hit, 1.0),
        RetrievalResult(content_hit, 0.5),
    ]


def test_ties_use_document_id_and_input_collection_is_unchanged():
    later = document("TEST-002", "Kafka", "")
    earlier = document("TEST-001", "Kafka", "")
    unrelated = document("TEST-003", "Redis", "")
    documents = [later, unrelated, earlier]

    assert rank_documents("Kafka", documents) == [
        RetrievalResult(earlier, 1.0),
        RetrievalResult(later, 1.0),
    ]
    assert documents == [later, unrelated, earlier]


@pytest.mark.parametrize("top_k", [0, -1, True, False, 1.5, "2", None])
def test_invalid_top_k_raises_value_error(top_k):
    with pytest.raises(ValueError, match="positive integer"):
        rank_documents("", [], top_k)
    with pytest.raises(ValueError, match="positive integer"):
        retrieve_baseline("Kafka", top_k)


def test_top_k_boundaries():
    doc = document("TEST-001", "Kafka", "")
    later = document("TEST-002", "Kafka", "")
    documents = [later, doc]
    assert rank_documents("Kafka", documents, top_k=1) == [RetrievalResult(doc, 1.0)]
    assert len(rank_documents("Kafka", documents, top_k=100)) == 2
    assert rank_documents("Kafka", []) == []


@pytest.mark.parametrize("query", ["", "  \t", "Orchid cultivation"])
def test_query_without_matches_returns_empty_list(query):
    assert retrieve_baseline(query) == []


def test_baseline_uses_repository_and_default_result_limit():
    results = retrieve_baseline("Payment incident")
    assert results == rank_documents("Payment incident", get_all_documents())
    assert len(results) == 5
    assert results[0] == RetrievalResult(get_document_by_id("DOC-004"), 1.0)


@pytest.mark.parametrize(("query", "expected_ids"), [
    ("Payment incident", ["DOC-004", "DOC-009"]),
    ("Payment architecture", ["DOC-003", "DOC-008"]),
    ("Security incident", ["DOC-006", "DOC-010"]),
])
def test_unrestricted_baseline_can_rank_private_documents_from_both_tenants(query, expected_ids):
    results = retrieve_baseline(query, top_k=2)
    assert [result.document.document_id for result in results] == expected_ids
    assert {result.document.tenant_id for result in results} == {TENANT_A, TENANT_B}
    assert all(result.document.visibility != PUBLIC for result in results)
