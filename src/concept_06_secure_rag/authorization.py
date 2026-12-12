"""Reserved for document authorization policies."""

from .models import UserContext, Document
from .models import (
    ADMIN, DEPARTMENT, DEVELOPER, ENGINEERING, OPERATIONS, PUBLIC, RESTRICTED,
    SECURITY, SUPPORT, TENANT, TENANT_A, TENANT_B
)

VALID_ROLES = {ADMIN, DEVELOPER, SUPPORT}
VALID_DEPT = {ENGINEERING, OPERATIONS, SECURITY}
VALID_TENANT = {TENANT_A, TENANT_B}
VALID_VISIBILITY = {
    PUBLIC, TENANT, DEPARTMENT, RESTRICTED
}

def validate_user_context(user: UserContext) -> bool:

    if not isinstance(user, UserContext):
        return False
    if not all(hasattr(user, field) for field in ("user_id", "tenant_id", "roles", "department")):
        return False

    # Validate user ID
    if not isinstance(user.user_id, str):
        return False

    if not user.user_id.strip():
        return False

    # Validate tenant
    if not isinstance(user.tenant_id, str):
        return False

    if user.tenant_id not in VALID_TENANT:
        return False

    # Validate roles
    if not isinstance(user.roles, set):
        return False

    if not user.roles:
        return False

    if not user.roles.issubset(VALID_ROLES):
        return False

    # Validate department
    if not isinstance(user.department, str):
        return False

    if user.department not in VALID_DEPT:
        return False

    return True

def validate_document_metadata(document: Document) -> bool:

    if not isinstance(document, Document):
        return False
    if not all(
        hasattr(document, field)
        for field in ("document_id", "visibility", "tenant_id", "department", "allowed_roles")
    ):
        return False

    if not isinstance(document.document_id, str):
        return False

    if not document.document_id.strip():
        return False

    if not isinstance(document.visibility, str):
        return False

    if document.visibility not in VALID_VISIBILITY:
        return False

    if not isinstance(document.allowed_roles, set):
        return False

    if not document.allowed_roles.issubset(VALID_ROLES):
        return False

    # PUBLIC visibility
    if document.visibility == PUBLIC:
        return (
            document.tenant_id is None
            and document.department is None
            and not document.allowed_roles
        )

    # Common tenant validation
    if not isinstance(document.tenant_id, str):
        return False

    if document.tenant_id not in VALID_TENANT:
        return False

    # TENANT visibility
    if document.visibility == TENANT:
        return (
            document.department is None
            and not document.allowed_roles
        )

    # DEPARTMENT visibility
    if document.visibility == DEPARTMENT:
        return (
            isinstance(document.department, str)
            and document.department in VALID_DEPT
            and not document.allowed_roles
        )

    # RESTRICTED visibility
    if document.visibility == RESTRICTED:
        return (
            document.department is None
            and bool(document.allowed_roles)
        )

    # Deny by default
    return False

def validate_tenant_access(
    user: UserContext,
    document: Document
) -> bool:

    user_validation = validate_user_context(user=user)
    document_validation = validate_document_metadata(document=document)

    if not user_validation or not document_validation:
        return False

    if document.visibility == PUBLIC:
        return True

    return user.tenant_id == document.tenant_id


def is_authorized(
    user: UserContext,
    document: Document
) -> bool:

    if not validate_tenant_access(user=user, document=document):
        return False

    if document.visibility in {PUBLIC, TENANT}:
        return True

    if document.visibility == DEPARTMENT:
        return user.department == document.department

    if document.visibility == RESTRICTED:
        return bool(user.roles.intersection(document.allowed_roles))

    return False
