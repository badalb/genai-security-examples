"""Build context from authoritative documents that pass authorization and scanning."""
from dataclasses import dataclass

from src.concept_02_indirect_prompt_injection.rag import (
    Document as ScanDocument,
    DocumentSecurityResult,
    scan_document,
)

from .authorization import (
    validate_document_metadata,
    validate_user_context,
    is_authorized
)

from .models import UserContext, Document

from .repository import get_document_by_id
from .retrieval import RetrievalResult, _is_searchable_document

@dataclass
class SecureContextResult:
    context: str
    included_document_ids: list[str]
    unauthorized_document_ids: list[str]
    suspicious_document_ids: list[str]
    invalid_document_count: int

def filter_authorized_results(
    user: UserContext,
    results: list[RetrievalResult]
) -> tuple[list[RetrievalResult], list[str]]:

    if not validate_user_context(user=user):
        return [], []

    authorized_results = []
    denied_results = []

    for result in results:

        if not isinstance(result, RetrievalResult):
            continue

        document = getattr(result, "document", None)

        if not isinstance(document, Document):
            continue

        if is_authorized(user=user, document=document):
            authorized_results.append(result)
        else:
            document_id = getattr(document, "document_id", None)

            if isinstance(document_id, str) and document_id.strip():
                denied_results.append(document_id)

    return authorized_results, denied_results


def build_secure_context(
    user: UserContext, results: list[RetrievalResult]
) -> SecureContextResult:
    """Re-resolve candidates by ID and exclude any candidate that fails a check.

    The invalid count covers malformed candidates, lookup misses, and check
    failures. An invalid identity short-circuits before inspecting candidates.
    """
    output = SecureContextResult("", [], [], [], 0)
    try:
        if not validate_user_context(user):
            return output
    except Exception:
        return output

    if not isinstance(results, list):
        output.invalid_document_count = 1
        return output

    seen = set()
    chunks = []
    for candidate in results:
        try:
            if not isinstance(candidate, RetrievalResult):
                raise ValueError("Invalid retrieval result.")
            document = getattr(candidate, "document", None)
            score = getattr(candidate, "score", None)
            if (
                not isinstance(document, Document)
                or type(score) not in (int, float)
                or not 0 <= score <= 1
            ):
                raise ValueError("Invalid retrieval result fields.")
            document_id = getattr(document, "document_id", None)
            if not isinstance(document_id, str) or not document_id.strip():
                raise ValueError("Invalid document ID.")
            if document_id in seen:
                continue

            authoritative = get_document_by_id(document_id)
            if (
                not _is_searchable_document(authoritative)
                or authoritative.document_id != document_id
                or not validate_document_metadata(authoritative)
            ):
                raise ValueError("Invalid authoritative document.")

            resolved = RetrievalResult(authoritative, score)
            allowed, denied = filter_authorized_results(user, [resolved])
            if not allowed:
                output.unauthorized_document_ids.extend(denied)
                continue

            scan = scan_document(ScanDocument(
                document_id=document_id, title=authoritative.title,
                source="repository", content=authoritative.content,
            ))
            if (
                not isinstance(scan, DocumentSecurityResult)
                or scan.document_id != document_id
                or type(scan.blocked) is not bool
            ):
                raise ValueError("Invalid document scan result.")
            if scan.blocked:
                output.suspicious_document_ids.append(document_id)
                continue

            chunks.append(
                f"[Document: {document_id}]\nTitle: {authoritative.title}\n"
                f"Content:\n{authoritative.content}"
            )
            output.included_document_ids.append(document_id)
            seen.add(document_id)
        except Exception:
            # Errors are recorded as counts only, without exception details.
            output.invalid_document_count += 1

    output.context = "\n\n---\n\n".join(chunks)
    return output
