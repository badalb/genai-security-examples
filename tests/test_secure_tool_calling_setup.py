from collections import Counter
from datetime import datetime, timezone

import pytest

from src.concept_07_secure_tool_calling import repository, tool_registry
from src.concept_07_secure_tool_calling.models import (
    ADMIN, APPROVAL_REQUIRED, CRITICAL, CUSTOMER, DEPLOYMENT, DEVELOPER, HIGH,
    INCIDENT, LOW, MEDIUM, OPERATOR, SERVICE, SUPPORT, TENANT_A, TENANT_B,
    ApprovalRecord, ToolAuditEntry, ToolCallRequest, ToolExecutionResult,
)


ROLES = {SUPPORT, DEVELOPER, OPERATOR, ADMIN}
EXPECTED_TOOLS = {
    "get_service_status": (ROLES, LOW, True, False, SERVICE, "service_id"),
    "get_incident_details": (ROLES, MEDIUM, True, False, INCIDENT, "incident_id"),
    "get_customer_details": ({SUPPORT, ADMIN}, HIGH, True, False, CUSTOMER, "customer_id"),
    "restart_service": ({OPERATOR, ADMIN}, HIGH, False, True, SERVICE, "service_id"),
    "rollback_deployment": ({OPERATOR, ADMIN}, CRITICAL, False, True, DEPLOYMENT, "deployment_id"),
    "delete_customer_data": ({ADMIN}, CRITICAL, False, True, CUSTOMER, "customer_id"),
}


def test_users_cover_both_tenants_and_all_single_roles():
    users = repository.get_all_users()
    assert len({user.user_id for user in users}) == len(users) == 10
    assert Counter(user.tenant_id for user in users) == {TENANT_A: 5, TENANT_B: 5}
    assert all(user.roles and user.roles <= ROLES for user in users)
    for tenant in (TENANT_A, TENANT_B):
        assert {next(iter(user.roles)) for user in users
                if user.tenant_id == tenant and len(user.roles) == 1} == ROLES
    assert sum(len(user.roles) > 1 for user in users) == 2
    for user in users:
        assert repository.get_user_by_id(user.user_id) == user


def test_resources_have_exact_authoritative_ownership_and_types():
    resources = repository.get_all_resources()
    assert len({resource.resource_id for resource in resources}) == len(resources) == 10
    expected = {}
    for tenant, suffix in ((TENANT_A, "A"), (TENANT_B, "B")):
        expected.update({
            f"SVC-{suffix}-001": (tenant, SERVICE), f"SVC-{suffix}-002": (tenant, SERVICE),
            f"INC-{suffix}-001": (tenant, INCIDENT), f"CUS-{suffix}-001": (tenant, CUSTOMER),
            f"DEP-{suffix}-001": (tenant, DEPLOYMENT),
        })
    assert {r.resource_id: (r.tenant_id, r.resource_type) for r in resources} == expected
    for resource in resources:
        assert repository.get_resource_by_id(resource.resource_id) == resource


def test_exactly_six_unique_tool_definitions_and_every_mutation_requires_approval():
    tools = tool_registry.get_all_tools()
    assert {tool.name for tool in tools} == EXPECTED_TOOLS.keys()
    assert len(tools) == 6
    assert all(tool.read_only or tool.requires_approval for tool in tools)


@pytest.mark.parametrize("name", EXPECTED_TOOLS)
def test_tool_policy_and_schema(name):
    roles, risk, read_only, approval, resource_type, argument = EXPECTED_TOOLS[name]
    tool = tool_registry.get_tool_definition(name)
    assert tool.name == name and tool.description
    assert (tool.allowed_roles, tool.risk_level, tool.read_only, tool.requires_approval,
            tool.resource_type) == (roles, risk, read_only, approval, resource_type)
    assert tool.argument_schema == {
        "type": "object", "properties": {argument: {"type": "string"}},
        "required": [argument], "additionalProperties": False,
    }


@pytest.mark.parametrize("lookup", [
    repository.get_user_by_id, repository.get_resource_by_id, tool_registry.get_tool_definition,
])
def test_unknown_ids_return_none(lookup):
    assert lookup("UNKNOWN") is None


@pytest.mark.parametrize("name", [
    "GET_SERVICE_STATUS", " get_service_status", "get_service_status ", "tools.get_service_status",
])
def test_tool_names_match_exactly(name):
    assert tool_registry.get_tool_definition(name) is None


def test_mutable_repository_and_registry_results_are_defensive_copies():
    getters = (repository.get_all_users, repository.get_all_resources, tool_registry.get_all_tools)
    before = [getter() for getter in getters]
    users, resources, tools = [getter() for getter in getters]
    users[0].roles.clear()
    resources[0].tenant_id = "UNKNOWN"
    tools[0].allowed_roles.clear()
    tools[0].argument_schema["properties"]["service_id"]["type"] = "integer"
    tools[0].argument_schema["required"].clear()
    repository.get_user_by_id("USER-B-001").roles.clear()
    repository.get_resource_by_id("SVC-B-001").name = "Changed"
    tool_registry.get_tool_definition("restart_service").argument_schema["properties"].clear()
    users.clear()
    resources.clear()
    tools.clear()
    assert [getter() for getter in getters] == before


def test_request_approval_result_and_audit_are_passive_records():
    request = ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})
    expiration = datetime(2030, 1, 1, tzinfo=timezone.utc)
    approval = ApprovalRecord("APPROVAL-001", "USER-A-003", TENANT_A, request.tool_name,
                              "synthetic-digest", "USER-A-004", expiration, False)
    result = ToolExecutionResult(APPROVAL_REQUIRED, "Synthetic pending approval.", None)
    audit = ToolAuditEntry(approval.user_id, request.tool_name, "setup", result.status, "Synthetic fixture.")
    assert approval.expires_at.utcoffset() is not None
    assert not approval.consumed and result.data is None
    assert audit.tool_name == request.tool_name
