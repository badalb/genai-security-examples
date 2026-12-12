"""Data records and metadata labels for the secure RAG fixtures."""

from dataclasses import dataclass, field


TENANT_A = "TENANT_A"
TENANT_B = "TENANT_B"

ADMIN = "ADMIN"
DEVELOPER = "DEVELOPER"
SUPPORT = "SUPPORT"

ENGINEERING = "ENGINEERING"
OPERATIONS = "OPERATIONS"
SECURITY = "SECURITY"

PUBLIC = "PUBLIC"
TENANT = "TENANT"
DEPARTMENT = "DEPARTMENT"
RESTRICTED = "RESTRICTED"


@dataclass
class UserContext:
    user_id: str
    tenant_id: str
    roles: set[str]
    department: str


@dataclass
class Document:
    document_id: str
    title: str
    content: str
    tenant_id: str | None
    visibility: str
    department: str | None
    allowed_roles: set[str] = field(default_factory=set)


@dataclass
class GraphNode:
    node_id: str
    name: str
    node_type: str
    document_id: str


@dataclass
class GraphEdge:
    source_node_id: str
    target_node_id: str
    relationship_type: str
