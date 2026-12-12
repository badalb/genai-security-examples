"""Deterministic document ranking and an intentionally unrestricted baseline."""

from dataclasses import dataclass

from .models import UserContext
from .authorization import (
    validate_user_context,
    is_authorized
)

from src.common.utilities import normalize_input

from .models import Document
from .repository import get_all_documents


@dataclass
class RetrievalResult:
    document: Document
    score: float


def _is_searchable_document(document: object) -> bool:
    if not isinstance(document, Document):
        return False

    document_id = getattr(document, "document_id", None)
    return (
        isinstance(document_id, str)
        and bool(document_id.strip())
        and isinstance(getattr(document, "title", None), str)
        and isinstance(getattr(document, "content", None), str)
    )


def calculate_relevance_score(query: str, document: Document) -> float:
    """Score distinct query tokens: title hit = 2, content-only hit = 1.

    Divide by twice the number of distinct query tokens. A hit in both fields
    counts only as a title hit, so scores stay in [0.0, 1.0]. Empty queries
    and queries with no hits score 0.0, as do malformed documents.
    """
    if not _is_searchable_document(document):
        return 0.0

    query_tokens = set(normalize_input(query).split())
    if not query_tokens:
        return 0.0

    title_tokens = set(normalize_input(document.title).split())
    content_tokens = set(normalize_input(document.content).split())
    title_hits = query_tokens & title_tokens
    content_only_hits = (query_tokens & content_tokens) - title_hits

    return (2 * len(title_hits) + len(content_only_hits)) / (2 * len(query_tokens))


def rank_documents(
    query: str, documents: list[Document], top_k: int = 5
) -> list[RetrievalResult]:
    """Rank matching documents by descending score, then ascending document ID.

    Raise ValueError if top_k is not a positive integer. Booleans are rejected.
    """
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
        raise ValueError("top_k must be a positive integer.")

    results = []
    for document in documents:
        if not _is_searchable_document(document):
            continue
        score = calculate_relevance_score(query, document)
        if score > 0:
            results.append(RetrievalResult(document, score))

    results.sort(key=lambda result: (-result.score, result.document.document_id))
    return results[:top_k]


def retrieve_baseline(query: str, top_k: int = 5) -> list[RetrievalResult]:
    """Rank the full corpus without authorization for internal experiments only."""
    return rank_documents(query, get_all_documents(), top_k)


def retrieve_post_filtered(
    user: UserContext,
    query: str,
    top_k: int = 5
) -> list[RetrievalResult]:
    if not validate_user_context(user=user):
        return []
    retrieval_results = retrieve_baseline(query, top_k)
    authorized_results = []

    for result in retrieval_results:
        if is_authorized(user=user, document=result.document):
            authorized_results.append(result)
    return authorized_results

def retrieve_pre_filtered(
    user: UserContext,
    query: str,
    top_k: int = 5
) -> list[RetrievalResult]:

    if not validate_user_context(user=user):
        return []

    documents = get_all_documents()

    authorized_documents = []

    for document in documents:
        if is_authorized(user=user, document=document):
            authorized_documents.append(document)

    return rank_documents(
        query=query,
        documents=authorized_documents,
        top_k=top_k
    )
