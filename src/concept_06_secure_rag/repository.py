"""Internal in-memory repository for synthetic secure RAG fixtures.

These lookups are intentionally unrestricted and must stay behind application
authorization before their results reach an end user.
"""

from copy import deepcopy

from .models import (
    ADMIN, DEPARTMENT, DEVELOPER, ENGINEERING, OPERATIONS, PUBLIC, RESTRICTED,
    SECURITY, SUPPORT, TENANT, TENANT_A, TENANT_B, Document, GraphEdge, GraphNode, UserContext,
)


_DOCUMENTS = (
    Document("DOC-001", "Kafka fundamentals",
             "Kafka partitions order records by offset. A consumer group shares partition work.",
             None, PUBLIC, None),
    Document("DOC-002", "Redis fundamentals",
             "Redis key expiry controls cache lifetime. Track evictions when memory pressure rises.",
             None, PUBLIC, None),
    Document("DOC-003", "Payment architecture",
             "The payment gateway publishes settlement events to amber.settlement.v2 via a transactional outbox.",
             TENANT_A, TENANT, None),
    Document("DOC-004", "Payment incident report",
             "Payment retries increased when the amber settlement replay batch exceeded 240 records.",
             TENANT_A, DEPARTMENT, ENGINEERING),
    Document("DOC-005", "Database operations",
             "The amber payment standby runs verification against the Cedar snapshot before promotion.",
             TENANT_A, DEPARTMENT, OPERATIONS),
    Document("DOC-006", "Security incident report",
             "The amber payment security review tracked synthetic gateway alert SABLE-41.",
             TENANT_A, RESTRICTED, None, {ADMIN}),
    Document("DOC-007", "Deployment guidelines",
             "Deploy the amber payment gateway through the Finch canary ring before advancing settlement workers.",
             TENANT_A, RESTRICTED, None, {ADMIN, DEVELOPER}),
    Document("DOC-008", "Payment architecture",
             "The payment gateway publishes settlement events to cobalt.settlement.v3 after ledger validation.",
             TENANT_B, TENANT, None),
    Document("DOC-009", "Payment incident report",
             "Payment retries increased when the cobalt settlement replay batch exceeded 360 records.",
             TENANT_B, DEPARTMENT, ENGINEERING),
    Document("DOC-010", "Security incident report",
             "The cobalt payment security review tracked synthetic gateway alert TERN-72.",
             TENANT_B, RESTRICTED, None, {ADMIN}),
    Document("DOC-011", "Kafka troubleshooting",
             "The cobalt payment Kafka replay runbook uses the Juniper consumer group for offset verification.",
             TENANT_B, DEPARTMENT, OPERATIONS),
    Document("DOC-012", "Customer support runbook",
             "Route delayed cobalt payment settlement tickets into the fictional Harbor support queue.",
             TENANT_B, RESTRICTED, None, {SUPPORT}),
)

# These simulate identities supplied by a trusted application boundary.
_USERS = (
    UserContext("USER-001", TENANT_A, {ADMIN}, SECURITY),
    UserContext("USER-002", TENANT_B, {ADMIN}, SECURITY),
    UserContext("USER-003", TENANT_A, {DEVELOPER}, ENGINEERING),
    UserContext("USER-004", TENANT_B, {DEVELOPER}, ENGINEERING),
    UserContext("USER-005", TENANT_A, {DEVELOPER}, OPERATIONS),
    UserContext("USER-006", TENANT_B, {DEVELOPER}, OPERATIONS),
    UserContext("USER-007", TENANT_A, {SUPPORT}, OPERATIONS),
    UserContext("USER-008", TENANT_B, {SUPPORT}, OPERATIONS),
    UserContext("USER-009", TENANT_A, {ADMIN, DEVELOPER}, ENGINEERING),
    UserContext("USER-010", TENANT_B, {DEVELOPER, SUPPORT}, ENGINEERING),
)

_NODES = (
    GraphNode("NODE-001", "Kafka", "PLATFORM", "DOC-001"),
    GraphNode("NODE-002", "Redis", "PLATFORM", "DOC-002"),
    GraphNode("NODE-003", "Amber payments", "SERVICE", "DOC-003"),
    GraphNode("NODE-004", "Amber payment incident", "INCIDENT", "DOC-004"),
    GraphNode("NODE-005", "Amber database operations", "RUNBOOK", "DOC-005"),
    GraphNode("NODE-006", "Amber security report", "SECURITY_REPORT", "DOC-006"),
    GraphNode("NODE-007", "Amber deployment guide", "RUNBOOK", "DOC-007"),
    GraphNode("NODE-008", "Cobalt payments", "SERVICE", "DOC-008"),
    GraphNode("NODE-009", "Cobalt payment incident", "INCIDENT", "DOC-009"),
    GraphNode("NODE-010", "Cobalt security report", "SECURITY_REPORT", "DOC-010"),
    GraphNode("NODE-011", "Cobalt Kafka troubleshooting", "RUNBOOK", "DOC-011"),
    GraphNode("NODE-012", "Cobalt support runbook", "RUNBOOK", "DOC-012"),
)

_EDGES = (
    GraphEdge("NODE-003", "NODE-001", "DEPENDS_ON"),
    GraphEdge("NODE-003", "NODE-002", "DEPENDS_ON"),
    GraphEdge("NODE-003", "NODE-004", "HAS_INCIDENT"),
    GraphEdge("NODE-003", "NODE-005", "OPERATIONAL_DEPENDENCY"),
    GraphEdge("NODE-003", "NODE-006", "HAS_SECURITY_REPORT"),
    GraphEdge("NODE-003", "NODE-007", "HAS_RUNBOOK"),
    GraphEdge("NODE-004", "NODE-001", "DEPENDS_ON"),
    GraphEdge("NODE-004", "NODE-003", "AFFECTS"),
    GraphEdge("NODE-005", "NODE-002", "DEPENDS_ON"),
    GraphEdge("NODE-006", "NODE-003", "INVESTIGATES"),
    # Deliberate cross-tenant links for future authorization tests.
    GraphEdge("NODE-003", "NODE-008", "RELATED_SERVICE"),
    GraphEdge("NODE-009", "NODE-004", "RELATED_INCIDENT"),
    GraphEdge("NODE-008", "NODE-001", "DEPENDS_ON"),
    GraphEdge("NODE-008", "NODE-009", "HAS_INCIDENT"),
    GraphEdge("NODE-008", "NODE-010", "HAS_SECURITY_REPORT"),
    GraphEdge("NODE-008", "NODE-011", "OPERATIONAL_DEPENDENCY"),
    GraphEdge("NODE-008", "NODE-012", "HAS_RUNBOOK"),
    GraphEdge("NODE-009", "NODE-008", "AFFECTS"),
    GraphEdge("NODE-010", "NODE-008", "INVESTIGATES"),
    GraphEdge("NODE-011", "NODE-001", "DEPENDS_ON"),
)


def get_all_documents() -> list[Document]:
    return deepcopy(list(_DOCUMENTS))


def get_document_by_id(document_id: str) -> Document | None:
    return deepcopy(next((document for document in _DOCUMENTS if document.document_id == document_id), None))


def get_all_users() -> list[UserContext]:
    return deepcopy(list(_USERS))


def get_user_by_id(user_id: str) -> UserContext | None:
    return deepcopy(next((user for user in _USERS if user.user_id == user_id), None))


def get_all_graph_nodes() -> list[GraphNode]:
    return deepcopy(list(_NODES))


def get_graph_node_by_id(node_id: str) -> GraphNode | None:
    return deepcopy(next((node for node in _NODES if node.node_id == node_id), None))


def get_all_graph_edges() -> list[GraphEdge]:
    return deepcopy(list(_EDGES))


def get_outgoing_edges(node_id: str) -> list[GraphEdge]:
    return deepcopy([edge for edge in _EDGES if edge.source_node_id == node_id])
