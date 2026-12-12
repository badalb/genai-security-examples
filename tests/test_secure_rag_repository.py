from collections import Counter

from src.concept_06_secure_rag import repository
from src.concept_06_secure_rag.models import (
    ADMIN, DEPARTMENT, DEVELOPER, ENGINEERING, OPERATIONS, PUBLIC, RESTRICTED,
    SECURITY, SUPPORT, TENANT, TENANT_A, TENANT_B,
)


def test_document_metadata_matches_the_fixture_policy_labels():
    documents = repository.get_all_documents()
    assert {doc.document_id: (doc.tenant_id, doc.visibility, doc.department, doc.allowed_roles)
            for doc in documents} == {
        "DOC-001": (None, PUBLIC, None, set()),
        "DOC-002": (None, PUBLIC, None, set()),
        "DOC-003": (TENANT_A, TENANT, None, set()),
        "DOC-004": (TENANT_A, DEPARTMENT, ENGINEERING, set()),
        "DOC-005": (TENANT_A, DEPARTMENT, OPERATIONS, set()),
        "DOC-006": (TENANT_A, RESTRICTED, None, {ADMIN}),
        "DOC-007": (TENANT_A, RESTRICTED, None, {ADMIN, DEVELOPER}),
        "DOC-008": (TENANT_B, TENANT, None, set()),
        "DOC-009": (TENANT_B, DEPARTMENT, ENGINEERING, set()),
        "DOC-010": (TENANT_B, RESTRICTED, None, {ADMIN}),
        "DOC-011": (TENANT_B, DEPARTMENT, OPERATIONS, set()),
        "DOC-012": (TENANT_B, RESTRICTED, None, {SUPPORT}),
    }
    assert len(documents) == 12
    assert all(doc.title and doc.content for doc in documents)


def test_tenant_documents_share_titles_but_keep_distinct_synthetic_facts():
    for left, right in [("DOC-003", "DOC-008"), ("DOC-004", "DOC-009"), ("DOC-006", "DOC-010")]:
        first = repository.get_document_by_id(left)
        second = repository.get_document_by_id(right)
        assert first.title == second.title
        assert first.content != second.content


def test_users_include_role_and_department_combinations_for_both_tenants():
    users = repository.get_all_users()
    assert len({user.user_id for user in users}) == len(users) == 10
    assert Counter(user.tenant_id for user in users) == {TENANT_A: 5, TENANT_B: 5}
    for tenant in (TENANT_A, TENANT_B):
        identities = {(frozenset(user.roles), user.department) for user in users if user.tenant_id == tenant}
        assert (frozenset({ADMIN}), SECURITY) in identities
        assert (frozenset({DEVELOPER}), ENGINEERING) in identities
        assert (frozenset({DEVELOPER}), OPERATIONS) in identities
        assert (frozenset({SUPPORT}), OPERATIONS) in identities
        assert any(len(roles) > 1 for roles, _ in identities)


def test_graph_references_and_security_fixture_edges():
    nodes = repository.get_all_graph_nodes()
    documents = repository.get_all_documents()
    edges = repository.get_all_graph_edges()
    node_ids = {node.node_id for node in nodes}
    assert len(node_ids) == len(nodes) == 12
    assert {node.document_id for node in nodes} == {doc.document_id for doc in documents}
    endpoints = {(edge.source_node_id, edge.target_node_id) for edge in edges}
    assert len(endpoints) == len(edges) == 20
    assert all({source, target} <= node_ids for source, target in endpoints)
    assert {
        ("NODE-003", "NODE-006"), ("NODE-006", "NODE-003"),
        ("NODE-003", "NODE-008"), ("NODE-003", "NODE-004"), ("NODE-004", "NODE-003"),
        ("NODE-003", "NODE-001"), ("NODE-004", "NODE-001"),
    } <= endpoints


def test_repository_lookup_returns_matching_records_and_outgoing_edges_only():
    for item in repository.get_all_documents():
        assert repository.get_document_by_id(item.document_id) == item
    for item in repository.get_all_users():
        assert repository.get_user_by_id(item.user_id) == item
    for item in repository.get_all_graph_nodes():
        assert repository.get_graph_node_by_id(item.node_id) == item
        assert repository.get_outgoing_edges(item.node_id) == [
            edge for edge in repository.get_all_graph_edges() if edge.source_node_id == item.node_id
        ]


def test_unknown_ids_and_nodes_without_outgoing_edges():
    assert repository.get_document_by_id("UNKNOWN") is None
    assert repository.get_user_by_id("UNKNOWN") is None
    assert repository.get_graph_node_by_id("UNKNOWN") is None
    assert repository.get_outgoing_edges("UNKNOWN") == []
    assert repository.get_outgoing_edges("NODE-001") == []


def test_repository_returns_snapshots_without_mutating_stored_metadata():
    repository.get_document_by_id("DOC-006").allowed_roles.clear()
    repository.get_user_by_id("USER-001").roles.clear()
    repository.get_all_graph_nodes()[0].document_id = "UNKNOWN"
    assert repository.get_document_by_id("DOC-006").allowed_roles == {ADMIN}
    assert repository.get_user_by_id("USER-001").roles == {ADMIN}
    assert repository.get_graph_node_by_id("NODE-001").document_id == "DOC-001"
