from dataclasses import replace

import pytest

from src.concept_06_secure_rag.authorization import (
    is_authorized,
    validate_document_metadata,
    validate_tenant_access,
    validate_user_context,
)
from src.concept_06_secure_rag.models import (
    ADMIN, DEVELOPER, ENGINEERING, OPERATIONS, PUBLIC, SUPPORT, TENANT_A, TENANT_B,
    Document, UserContext,
)
from src.concept_06_secure_rag.repository import get_all_documents, get_all_users, get_document_by_id


def valid_user():
    return UserContext("TEST-USER", TENANT_A, {DEVELOPER}, ENGINEERING)


@pytest.mark.parametrize("user", get_all_users(), ids=lambda user: user.user_id)
def test_repository_identities_are_valid(user):
    assert validate_user_context(user)


def test_multiple_valid_roles_are_accepted():
    assert validate_user_context(replace(valid_user(), roles={ADMIN, DEVELOPER, SUPPORT}))


@pytest.mark.parametrize("user", [None, {}, "user", 7, object()])
def test_invalid_user_objects_are_denied(user):
    assert not validate_user_context(user)
    assert not validate_tenant_access(user, get_document_by_id("DOC-001"))
    assert not is_authorized(user, get_document_by_id("DOC-001"))


@pytest.mark.parametrize(("field", "value"), [
    ("user_id", ""), ("user_id", " \t\n"), ("user_id", 7), ("user_id", None),
    ("tenant_id", None), ("tenant_id", ""), ("tenant_id", 7), ("tenant_id", "UNKNOWN"),
    ("roles", None), ("roles", set()), ("roles", [DEVELOPER]), ("roles", "DEVELOPER"),
    ("roles", {DEVELOPER, "UNKNOWN"}), ("roles", {7}),
    ("department", None), ("department", 7), ("department", ""), ("department", "UNKNOWN"),
])
def test_invalid_identity_fields_are_denied(field, value):
    user = replace(valid_user(), **{field: value})
    assert not validate_user_context(user)
    assert not is_authorized(user, get_document_by_id("DOC-001"))


@pytest.mark.parametrize("document", get_all_documents(), ids=lambda doc: doc.document_id)
def test_repository_document_metadata_is_valid(document):
    assert validate_document_metadata(document)


@pytest.mark.parametrize(("document_id", "changes"), [
    ("DOC-001", {"document_id": ""}),
    ("DOC-001", {"document_id": " \t"}),
    ("DOC-001", {"document_id": 7}),
    ("DOC-001", {"visibility": "UNKNOWN"}),
    ("DOC-001", {"visibility": None}),
    ("DOC-001", {"tenant_id": TENANT_A}),
    ("DOC-001", {"department": ENGINEERING}),
    ("DOC-001", {"allowed_roles": {ADMIN}}),
    ("DOC-003", {"tenant_id": None}),
    ("DOC-003", {"tenant_id": "UNKNOWN"}),
    ("DOC-003", {"department": ENGINEERING}),
    ("DOC-003", {"allowed_roles": {ADMIN}}),
    ("DOC-004", {"department": None}),
    ("DOC-004", {"department": "UNKNOWN"}),
    ("DOC-004", {"allowed_roles": {ADMIN}}),
    ("DOC-006", {"department": ENGINEERING}),
    ("DOC-006", {"allowed_roles": set()}),
    ("DOC-006", {"allowed_roles": [ADMIN]}),
    ("DOC-006", {"allowed_roles": {"UNKNOWN"}}),
])
def test_invalid_document_metadata_is_denied(document_id, changes):
    document = replace(get_document_by_id(document_id), **changes)
    assert not validate_document_metadata(document)
    assert not validate_tenant_access(valid_user(), document)
    assert not is_authorized(valid_user(), document)


@pytest.mark.parametrize("document", [None, {}, "document", 7])
def test_invalid_document_objects_are_denied(document):
    assert not validate_document_metadata(document)
    assert not is_authorized(valid_user(), document)


def test_tenant_validation_precedes_department_and_role_rules():
    local_engineer = valid_user()
    other_admin = replace(local_engineer, tenant_id=TENANT_B, roles={ADMIN})
    department_document = get_document_by_id("DOC-004")
    restricted_document = get_document_by_id("DOC-006")

    assert validate_tenant_access(local_engineer, restricted_document)
    assert not is_authorized(local_engineer, restricted_document)
    assert not validate_tenant_access(other_admin, department_document)
    assert not validate_tenant_access(other_admin, restricted_document)
    assert not is_authorized(other_admin, restricted_document)
    assert not is_authorized(replace(local_engineer, department=OPERATIONS), department_document)


EXPECTED_ALLOWED = {
    "USER-001": (1, 2, 3, 6, 7),
    "USER-002": (1, 2, 8, 10),
    "USER-003": (1, 2, 3, 4, 7),
    "USER-004": (1, 2, 8, 9),
    "USER-005": (1, 2, 3, 5, 7),
    "USER-006": (1, 2, 8, 11),
    "USER-007": (1, 2, 3, 5),
    "USER-008": (1, 2, 8, 11, 12),
    "USER-009": (1, 2, 3, 4, 6, 7),
    "USER-010": (1, 2, 8, 9, 12),
}


def test_full_authorization_matrix_matches_fixture_expectations():
    users = get_all_users()
    documents = get_all_documents()
    assert {user.user_id for user in users} == EXPECTED_ALLOWED.keys()
    assert len(users) * len(documents) == 120
    for user in users:
        allowed = {f"DOC-{number:03d}" for number in EXPECTED_ALLOWED[user.user_id]}
        for document in documents:
            assert is_authorized(user, document) == (document.document_id in allowed), (
                user.user_id, document.document_id
            )
            if document.visibility != PUBLIC and document.tenant_id != user.tenant_id:
                assert not is_authorized(user, document)


def test_missing_user_attribute_should_fail_closed():
    user = UserContext.__new__(UserContext)
    assert not validate_user_context(user)
    assert not validate_tenant_access(user, get_document_by_id("DOC-001"))
    assert not is_authorized(user, get_document_by_id("DOC-001"))


def test_missing_document_attribute_should_fail_closed():
    document = Document.__new__(Document)
    assert not validate_document_metadata(document)
    assert not validate_tenant_access(valid_user(), document)
    assert not is_authorized(valid_user(), document)


@pytest.mark.parametrize("field", ["user_id", "tenant_id", "roles", "department"])
def test_each_missing_user_attribute_is_denied(field):
    user = valid_user()
    document = get_document_by_id("DOC-001")
    assert is_authorized(user, document)
    delattr(user, field)

    assert validate_user_context(user) is False
    assert validate_tenant_access(user, document) is False
    assert is_authorized(user, document) is False


@pytest.mark.parametrize("field", ["document_id", "visibility", "tenant_id", "department", "allowed_roles"])
@pytest.mark.parametrize("document_id", ["DOC-001", "DOC-003", "DOC-004", "DOC-007"])
def test_each_missing_security_metadata_attribute_is_denied(field, document_id):
    user = valid_user()
    document = get_document_by_id(document_id)
    assert is_authorized(user, document)
    delattr(document, field)

    assert validate_document_metadata(document) is False
    assert validate_tenant_access(user, document) is False
    assert is_authorized(user, document) is False
