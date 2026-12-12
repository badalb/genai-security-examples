from copy import deepcopy
from dataclasses import replace
from importlib import import_module
from itertools import product
import sys

import pytest

from src.concept_07_secure_tool_calling.argument_validator import (
    validate_argument_schema, validate_resource_identifier, validate_tool_arguments,
)
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


DEMO = import_module("examples.07_tool_argument_validation_demo")


@pytest.mark.parametrize(("resource_type", "prefix", "tenant"), [
    (resource_type, prefix, tenant)
    for (resource_type, prefix), tenant in product(
        (("SERVICE", "SVC"), ("INCIDENT", "INC"), ("CUSTOMER", "CUS"), ("DEPLOYMENT", "DEP")),
        "AB",
    )
])
def test_identifier_matches_resource_type_and_both_tenants(resource_type, prefix, tenant):
    assert validate_resource_identifier(f"{prefix}-{tenant}-000", resource_type) is True
    assert validate_resource_identifier(f"{prefix}-{tenant}-999", resource_type) is True


@pytest.mark.parametrize(("identifier", "resource_type"), [
    (1, "SERVICE"), (None, "SERVICE"), (b"SVC-A-001", "SERVICE"),
    ("SVC-A-001", []), ("SVC-A-001", "UNKNOWN"), ("", "SERVICE"),
    ("SVC-A-001 ", "SERVICE"), ("SVC-A-001\n", "SERVICE"),
    ("SVC-C-001", "SERVICE"), ("SVC-A-0000", "SERVICE"), ("SVC-A-01", "SERVICE"),
    ("SVC-A-００１", "SERVICE"), ("svc-a-001", "SERVICE"), ("../SVC-A-001", "SERVICE"),
    ("INC-A-001", "SERVICE"), ("SVC\u2011A-001", "SERVICE"),
])
def test_malformed_identifier_or_parameters_are_rejected(identifier, resource_type):
    assert validate_resource_identifier(identifier, resource_type) is False


@pytest.mark.parametrize(("name", "key", "prefix"), DEMO.TOOL_CASES)
def test_each_tool_accepts_the_required_schema_in_isolation(name, key, prefix):
    tool = replace(get_tool_definition(name), argument_schema={
        "type": "object", "properties": {key: {"type": "string"}},
        "required": [key], "additionalProperties": False,
    })
    assert validate_argument_schema(tool) is True


@pytest.mark.parametrize("name", [name for name, _, _ in DEMO.TOOL_CASES])
def test_each_registered_tool_schema_is_accepted(name):
    assert validate_argument_schema(get_tool_definition(name)) is True


@pytest.mark.parametrize("changes", [
    {"required": ["customer_id"]}, {"required": []},
    {"required": ["service_id", "customer_id"]}, {"required": ["service_id", "service_id"]},
    {"required": False}, {"required": 1}, {"required": "True"},
    {"properties": {"customer_id": {"type": "string"}}},
    {"properties": {"service_id": {"type": "string"}, "extra": {}}},
    {"properties": []}, {"properties": {"service_id": None}},
    {"properties": {"service_id": []}}, {"properties": {"service_id": {}}},
    {"properties": {"service_id": {"type": "string", "extra": False}}},
    {"properties": {"service_id": {"type": "integer"}}},
    {"properties": {"service_id": {"type": ["string"]}}},
    {"additionalProperties": True}, {"additionalProperties": 0}, {"additionalProperties": "False"},
    {"type": "array"}, {"unexpected": False},
])
def test_schema_rejects_invalid_keys_definitions_and_properties(changes):
    tool = get_tool_definition("get_service_status")
    schema = tool.argument_schema | changes
    assert validate_argument_schema(replace(tool, argument_schema=schema)) is False


@pytest.mark.parametrize("field", ["type", "properties", "required", "additionalProperties"])
def test_schema_rejects_each_missing_top_level_property(field):
    tool = get_tool_definition("get_service_status")
    del tool.argument_schema[field]
    assert validate_argument_schema(tool) is False


def test_schema_rejects_obsolete_flat_contract():
    tool = get_tool_definition("get_service_status")
    schema = {"service_id": {"type": "string", "required": True}}
    assert validate_argument_schema(replace(tool, argument_schema=schema)) is False


@pytest.mark.parametrize("field", ["argument_schema", "resource_type", "name"])
def test_missing_tool_attributes_fail_schema_and_argument_validation(field):
    tool = get_tool_definition("get_service_status")
    delattr(tool, field)
    assert validate_argument_schema(tool) is False
    assert validate_tool_arguments(tool, {"service_id": "SVC-A-001"}) is False


def test_invalid_tool_metadata_fails_schema_validation():
    tool = replace(get_tool_definition("get_service_status"), risk_level="UNKNOWN")
    assert validate_argument_schema(tool) is False


def argument_cases():
    for case in DEMO.validation_cases():
        label = f"{case.tool.name}-{case.setup}-{case.category}"
        yield pytest.param(case, id=label)


@pytest.mark.parametrize("case", list(argument_cases()))
def test_independently_labeled_tool_argument_scenarios(case):
    assert validate_tool_arguments(case.tool, case.arguments) is case.expected


@pytest.mark.parametrize("arguments", [None, [], [("service_id", "SVC-A-001")], "SVC-A-001"])
def test_argument_container_must_be_a_dictionary(arguments):
    tool = get_tool_definition("get_service_status")
    assert validate_tool_arguments(tool, arguments) is False


def test_validation_leaves_inputs_unchanged_and_uses_no_repository_or_executor():
    tool = get_tool_definition("get_service_status")
    values = {"service_id": "SVC-B-999"}
    before = deepcopy((tool, values))
    observed = []
    blocked_modules = {"repository", "tool_registry", "tools", "executor"}

    def track_calls(frame, event, arg):
        if event == "call":
            package, _, module = frame.f_globals.get("__name__", "").rpartition(".")
            if package == "src.concept_07_secure_tool_calling" and module in blocked_modules:
                observed.append(module)

    previous = sys.getprofile()
    sys.setprofile(track_calls)
    try:
        assert validate_argument_schema(tool) is True
        assert validate_tool_arguments(tool, values) is True
    finally:
        sys.setprofile(previous)

    assert observed == []
    assert (tool, values) == before
