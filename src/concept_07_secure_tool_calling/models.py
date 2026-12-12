"""Data contracts and policy labels for synthetic secure tool calling."""

from dataclasses import dataclass
from datetime import datetime

TENANT_A = "TENANT_A"
TENANT_B = "TENANT_B"

SUPPORT = "SUPPORT"
DEVELOPER = "DEVELOPER"
OPERATOR = "OPERATOR"
ADMIN = "ADMIN"

SERVICE = "SERVICE"
INCIDENT = "INCIDENT"
CUSTOMER = "CUSTOMER"
DEPLOYMENT = "DEPLOYMENT"

LOW = "LOW"
MEDIUM = "MEDIUM"
HIGH = "HIGH"
CRITICAL = "CRITICAL"

SUCCESS = "SUCCESS"
BLOCKED = "BLOCKED"
APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
ERROR = "ERROR"


@dataclass
class UserContext:
    user_id: str
    tenant_id: str
    roles: set[str]


@dataclass
class ToolDefinition:
    name: str
    description: str
    allowed_roles: set[str]
    risk_level: str
    read_only: bool
    requires_approval: bool
    resource_type: str
    argument_schema: dict


@dataclass
class ToolCallRequest:
    tool_name: str
    arguments: dict


@dataclass
class Resource:
    resource_id: str
    resource_type: str
    tenant_id: str
    name: str


@dataclass
class ApprovalRecord:
    """Approval metadata. Supply expires_at as a timezone-aware datetime."""

    approval_id: str
    user_id: str
    tenant_id: str
    tool_name: str
    arguments_digest: str
    approved_by: str
    expires_at: datetime
    consumed: bool


@dataclass
class ToolExecutionResult:
    status: str
    message: str
    data: dict | None


@dataclass
class ToolAuditEntry:
    user_id: str
    tool_name: str
    stage: str
    outcome: str
    reason: str
