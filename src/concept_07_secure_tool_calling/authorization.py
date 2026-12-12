"""Identity and tool definition validation for secure tool calling."""

from .models import (
    ADMIN, CRITICAL, CUSTOMER, DEPLOYMENT, DEVELOPER, HIGH, INCIDENT, LOW,
    MEDIUM, OPERATOR, SERVICE, SUPPORT, TENANT_A, TENANT_B, ToolDefinition, UserContext,
)


_SUPPORTED_TENANTS = {TENANT_A, TENANT_B}
_SUPPORTED_ROLES = {SUPPORT, DEVELOPER, OPERATOR, ADMIN}
_SUPPORTED_RISK_LEVELS = {LOW, MEDIUM, HIGH, CRITICAL}
_SUPPORTED_RESOURCE_TYPES = {SERVICE, INCIDENT, CUSTOMER, DEPLOYMENT}


def validate_user_context(user: UserContext) -> bool:
    """Return whether the identity has all required fields and supported values."""
    if not isinstance(user, UserContext):
        return False

    user_id = getattr(user, "user_id", None)
    tenant_id = getattr(user, "tenant_id", None)
    roles = getattr(user, "roles", None)

    return (
        isinstance(user_id, str)
        and bool(user_id.strip())
        and isinstance(tenant_id, str)
        and tenant_id in _SUPPORTED_TENANTS
        and isinstance(roles, set)
        and bool(roles)
        and all(isinstance(role, str) and role in _SUPPORTED_ROLES for role in roles)
    )


def validate_tool_definition(tool: ToolDefinition) -> bool:
    """Return whether a tool definition has valid metadata fields."""
    if not isinstance(tool, ToolDefinition):
        return False

    name = getattr(tool, "name", None)
    description = getattr(tool, "description", None)
    roles = getattr(tool, "allowed_roles", None)
    risk_level = getattr(tool, "risk_level", None)
    read_only = getattr(tool, "read_only", None)
    requires_approval = getattr(tool, "requires_approval", None)
    resource_type = getattr(tool, "resource_type", None)
    schema = getattr(tool, "argument_schema", None)

    return (
        isinstance(name, str)
        and bool(name.strip())
        and isinstance(description, str)
        and bool(description.strip())
        and isinstance(roles, set)
        and bool(roles)
        and all(isinstance(role, str) and role in _SUPPORTED_ROLES for role in roles)
        and isinstance(risk_level, str)
        and risk_level in _SUPPORTED_RISK_LEVELS
        and isinstance(read_only, bool)
        and isinstance(requires_approval, bool)
        and (read_only or requires_approval)
        and isinstance(resource_type, str)
        and resource_type in _SUPPORTED_RESOURCE_TYPES
        and isinstance(schema, dict)
        and bool(schema)
    )


def is_tool_authorized(user: UserContext, tool: ToolDefinition) -> bool:
    """Allow a valid identity when at least one role is allowed by the tool."""
    if not validate_user_context(user) or not validate_tool_definition(tool):
        return False

    return not user.roles.isdisjoint(tool.allowed_roles)
