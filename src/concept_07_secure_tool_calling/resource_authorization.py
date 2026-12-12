"""Resource metadata validation and tenant authorization for secure tool calling."""

from .argument_validator import (
    RESOURCE_ARGUMENT_NAMES,
    validate_resource_identifier,
    validate_tool_arguments,
)
from .authorization import validate_tool_definition, validate_user_context
from .models import TENANT_A, TENANT_B, Resource, ToolDefinition, UserContext
from .repository import get_resource_by_id


_TENANT_BY_SEGMENT = {"A": TENANT_A, "B": TENANT_B}


def validate_resource_metadata(resource: Resource) -> bool:
    """Require valid resource fields and agreement between ID and tenant."""
    if not isinstance(resource, Resource):
        return False

    resource_id = getattr(resource, "resource_id", None)
    resource_type = getattr(resource, "resource_type", None)
    tenant_id = getattr(resource, "tenant_id", None)
    name = getattr(resource, "name", None)
    if not validate_resource_identifier(resource_id, resource_type):
        return False

    return (
        isinstance(tenant_id, str)
        and tenant_id == _TENANT_BY_SEGMENT[resource_id.split("-")[1]]
        and isinstance(name, str)
        and bool(name.strip())
    )


def is_resource_authorized(
    user: UserContext,
    tool: ToolDefinition,
    resource: Resource
) -> bool:
    """Require valid metadata, a matching resource type, and the same tenant."""
    return (
        validate_user_context(user)
        and validate_tool_definition(tool)
        and validate_resource_metadata(resource)
        and tool.resource_type == resource.resource_type
        and user.tenant_id == resource.tenant_id
    )


def resolve_authorized_resource(
    user: UserContext,
    tool: ToolDefinition,
    arguments: dict
) -> Resource | None:
    """Resolve a validated identifier and return only an authorized resource."""
    if not validate_user_context(user) or not validate_tool_arguments(tool, arguments):
        return None

    resource_id = arguments[RESOURCE_ARGUMENT_NAMES[tool.resource_type]]
    try:
        resource = get_resource_by_id(resource_id)
    except Exception:
        return None

    if (
        not isinstance(resource, Resource)
        or getattr(resource, "resource_id", None) != resource_id
        or not is_resource_authorized(user, tool, resource)
    ):
        return None

    return resource
