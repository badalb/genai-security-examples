import re

from .authorization import validate_tool_definition
from .models import ToolDefinition


RESOURCE_ID_PATTERNS = {
    "SERVICE": r"SVC-[AB]-[0-9]{3}",
    "INCIDENT": r"INC-[AB]-[0-9]{3}",
    "CUSTOMER": r"CUS-[AB]-[0-9]{3}",
    "DEPLOYMENT": r"DEP-[AB]-[0-9]{3}",
}

RESOURCE_ARGUMENT_NAMES = {
    "SERVICE": "service_id",
    "INCIDENT": "incident_id",
    "CUSTOMER": "customer_id",
    "DEPLOYMENT": "deployment_id",
}


def validate_resource_identifier(
    resource_id: str,
    resource_type: str
) -> bool:
    """Check the exact identifier format for the requested resource type."""
    if not isinstance(resource_id, str) or not isinstance(resource_type, str):
        return False

    pattern = RESOURCE_ID_PATTERNS.get(resource_type)
    return pattern is not None and re.fullmatch(pattern, resource_id) is not None


def validate_argument_schema(tool: ToolDefinition) -> bool:
    """Validate the schema for exactly one required resource identifier."""

    if not validate_tool_definition(tool):
        return False

    argument_name = RESOURCE_ARGUMENT_NAMES.get(tool.resource_type)
    schema = tool.argument_schema

    if argument_name is None:
        return False

    if schema.keys() != {
        "type",
        "properties",
        "required",
        "additionalProperties"
    }:
        return False

    if schema["type"] != "object":
        return False

    if schema["additionalProperties"] is not False:
        return False

    required = schema["required"]

    if not isinstance(required, list):
        return False

    if required != [argument_name]:
        return False

    properties = schema["properties"]

    if not isinstance(properties, dict):
        return False

    if properties.keys() != {argument_name}:
        return False

    definition = properties[argument_name]

    return (
        isinstance(definition, dict)
        and definition.keys() == {"type"}
        and isinstance(definition["type"], str)
        and definition["type"] == "string"
    )


def validate_tool_arguments(
    tool: ToolDefinition,
    arguments: dict
) -> bool:
    """Validate the single resource identifier supplied for a tool."""
    if not validate_argument_schema(tool) or not isinstance(arguments, dict):
        return False

    argument_name = RESOURCE_ARGUMENT_NAMES[tool.resource_type]
    if arguments.keys() != {argument_name}:
        return False

    return validate_resource_identifier(arguments[argument_name], tool.resource_type)
