from dataclasses import replace

import pytest

from src.concept_07_secure_tool_calling.argument_validator import (
    validate_argument_schema, validate_resource_identifier, validate_tool_arguments,
)
from src.concept_07_secure_tool_calling.repository import get_all_resources
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


@pytest.mark.parametrize("resource", get_all_resources(), ids=lambda resource: resource.resource_id)
def test_registered_resource_identifier_format(resource):
    assert validate_resource_identifier(resource.resource_id, resource.resource_type) is True


@pytest.mark.parametrize(("resource_id", "resource_type"), [
    (None, "SERVICE"),
    (123, "SERVICE"),
    (b"SVC-A-001", "SERVICE"),
    ("SVC-A-001", None),
    ("SVC-A-001", []),
    ("SVC-A-001", "UNKNOWN"),
    ("SVC-A-001", "service"),
    ("SVC-A-001", "INCIDENT"),
    ("SVC-C-001", "SERVICE"),
    ("SVC-A-01", "SERVICE"),
    ("SVC-A-0001", "SERVICE"),
    ("SVC-A-٠٠١", "SERVICE"),
    (" SVC-A-001", "SERVICE"),
    ("SVC-A-001\n", "SERVICE"),
    ("SVC-A-001-extra", "SERVICE"),
    ("svc-a-001", "SERVICE"),
])
def test_invalid_resource_identifier_is_rejected(resource_id, resource_type):
    assert validate_resource_identifier(resource_id, resource_type) is False


@pytest.mark.parametrize(("tool_name", "argument_name"), [
    ("get_service_status", "service_id"),
    ("get_incident_details", "incident_id"),
    ("get_customer_details", "customer_id"),
    ("rollback_deployment", "deployment_id"),
])
def test_argument_schema_requires_the_resource_specific_argument(tool_name, argument_name):
    tool = get_tool_definition(tool_name)
    schema = {
        "type": "object", "properties": {argument_name: {"type": "string"}},
        "required": [argument_name], "additionalProperties": False,
    }
    assert validate_argument_schema(replace(tool, argument_schema=schema)) is True


@pytest.mark.parametrize("changes", [
    {"properties": {"incident_id": {"type": "string"}}},
    {"properties": {"service_id": {"type": "string"}, "extra": {}}},
    {"properties": {"service_id": "string"}},
    {"properties": {"service_id": {}}},
    {"properties": {"service_id": {"type": "string", "extra": False}}},
    {"properties": {"service_id": {"type": "integer"}}},
    {"required": 1},
    {"required": False},
])
def test_malformed_argument_schemas_fail_closed(changes):
    tool = get_tool_definition("get_service_status")
    assert validate_argument_schema(replace(tool, argument_schema=tool.argument_schema | changes)) is False


def test_argument_schema_requires_a_valid_tool_definition():
    tool = get_tool_definition("get_service_status")
    assert validate_argument_schema(replace(tool, name="")) is False


@pytest.mark.parametrize(("tool_name", "argument_name", "resource_id"), [
    ("get_service_status", "service_id", "SVC-A-001"),
    ("get_incident_details", "incident_id", "INC-B-001"),
    ("get_customer_details", "customer_id", "CUS-A-001"),
    ("rollback_deployment", "deployment_id", "DEP-B-001"),
])
def test_valid_tool_arguments(tool_name, argument_name, resource_id):
    tool = get_tool_definition(tool_name)
    assert validate_tool_arguments(tool, {argument_name: resource_id}) is True


@pytest.mark.parametrize("arguments", [
    None, [("service_id", "SVC-A-001")], {}, {"incident_id": "SVC-A-001"},
    {"service_id": "SVC-A-001", "extra": True}, {"service_id": 1},
    {"service_id": "INC-A-001"}, {"service_id": "SVC-A-001\n"},
])
def test_invalid_tool_arguments(arguments):
    tool = get_tool_definition("get_service_status")
    assert validate_tool_arguments(tool, arguments) is False


def test_tool_arguments_require_valid_schema():
    tool = get_tool_definition("get_service_status")
    tool.argument_schema["required"] = []
    assert validate_tool_arguments(tool, {"service_id": "SVC-A-001"}) is False
