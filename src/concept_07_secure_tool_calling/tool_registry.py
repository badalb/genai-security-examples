"""Static tool metadata. The registry has no executable handlers."""

from copy import deepcopy

from .models import (
    ADMIN, CRITICAL, CUSTOMER, DEPLOYMENT, DEVELOPER, HIGH, INCIDENT, LOW,
    MEDIUM, OPERATOR, SERVICE, SUPPORT, ToolDefinition,
)


def _resource_schema(argument: str) -> dict:
    return {
        "type": "object",
        "properties": {argument: {"type": "string"}},
        "required": [argument],
        "additionalProperties": False,
    }


_TOOLS = {
    tool.name: tool
    for tool in (
        ToolDefinition("get_service_status", "Read a service's status.",
                       {SUPPORT, DEVELOPER, OPERATOR, ADMIN}, LOW, True, False,
                       SERVICE, _resource_schema("service_id")),
        ToolDefinition("get_incident_details", "Read incident details.",
                       {SUPPORT, DEVELOPER, OPERATOR, ADMIN}, MEDIUM, True, False,
                       INCIDENT, _resource_schema("incident_id")),
        ToolDefinition("get_customer_details", "Read customer account details.",
                       {SUPPORT, ADMIN}, HIGH, True, False, CUSTOMER, _resource_schema("customer_id")),
        ToolDefinition("restart_service", "Request a service restart.",
                       {OPERATOR, ADMIN}, HIGH, False, True, SERVICE, _resource_schema("service_id")),
        ToolDefinition("rollback_deployment", "Request a deployment rollback.",
                       {OPERATOR, ADMIN}, CRITICAL, False, True, DEPLOYMENT, _resource_schema("deployment_id")),
        ToolDefinition("delete_customer_data", "Request customer data deletion.",
                       {ADMIN}, CRITICAL, False, True, CUSTOMER, _resource_schema("customer_id")),
    )
}


def get_all_tools() -> list[ToolDefinition]:
    return deepcopy(list(_TOOLS.values()))


def get_tool_definition(tool_name: str) -> ToolDefinition | None:
    return deepcopy(_TOOLS.get(tool_name))
