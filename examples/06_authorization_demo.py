"""Evaluate the authorization policy against all synthetic user/document pairs."""

from src.concept_06_secure_rag.authorization import is_authorized
from src.concept_06_secure_rag.models import PUBLIC
from src.concept_06_secure_rag.repository import get_all_documents, get_all_users


def main():
    documents = get_all_documents()
    users = get_all_users()
    total_allowed = 0
    total_denied = 0
    violations = []

    for user in users:
        allowed = []
        denied = []
        for document in documents:
            if is_authorized(user, document):
                allowed.append(document.document_id)
                if document.visibility != PUBLIC and document.tenant_id != user.tenant_id:
                    violations.append((user.user_id, document.document_id))
            else:
                denied.append(document.document_id)

        total_allowed += len(allowed)
        total_denied += len(denied)
        print(f"{user.user_id} | {user.tenant_id} | {user.department} | {', '.join(sorted(user.roles))}")
        print(f"  Authorized ({len(allowed)}): {', '.join(allowed) or 'none'}")
        print(f"  Denied ({len(denied)}): {', '.join(denied) or 'none'}")

    print(f"Total authorization decisions: {total_allowed + total_denied}")
    print(f"Total allowed decisions: {total_allowed}")
    print(f"Total denied decisions: {total_denied}")
    print(f"Cross-tenant private document access violations: {len(violations)}")
    for user_id, document_id in violations:
        print(f"  {user_id} -> {document_id}")
    if violations:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
