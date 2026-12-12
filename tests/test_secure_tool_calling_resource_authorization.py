from copy import deepcopy
from dataclasses import replace
import sys
from unittest.mock import patch

import pytest

from src.concept_07_secure_tool_calling.authorization import is_tool_authorized
from src.concept_07_secure_tool_calling.models import TENANT_A, TENANT_B
from src.concept_07_secure_tool_calling.repository import get_all_resources, get_resource_by_id, get_user_by_id
from src.concept_07_secure_tool_calling.resource_authorization import (
    is_resource_authorized, resolve_authorized_resource, validate_resource_metadata,
)
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


@pytest.mark.parametrize("resource", get_all_resources(), ids=lambda resource: resource.resource_id)
def test_valid_resource_metadata(resource):
    assert validate_resource_metadata(resource) is True


@pytest.mark.parametrize("resource", [None, {}, "SVC-A-001"])
def test_non_resource_is_rejected(resource):
    assert validate_resource_metadata(resource) is False


@pytest.mark.parametrize("field", ["resource_id", "resource_type", "tenant_id", "name"])
def test_missing_resource_field_is_rejected(field):
    resource = get_resource_by_id("SVC-A-001")
    delattr(resource, field)
    assert validate_resource_metadata(resource) is False


@pytest.mark.parametrize("changes", [
    {"resource_id": None}, {"resource_id": "INC-A-001"}, {"resource_id": "svc-a-001"},
    {"resource_type": "UNKNOWN"}, {"resource_type": []}, {"tenant_id": "UNKNOWN"},
    {"tenant_id": []}, {"name": ""}, {"name": " \t"}, {"name": 123},
])
def test_malformed_resource_fields_are_rejected(changes):
    assert validate_resource_metadata(replace(get_resource_by_id("SVC-A-001"), **changes)) is False


@pytest.mark.parametrize(("resource_id", "wrong_tenant"), [
    ("SVC-A-001", TENANT_B), ("SVC-B-001", TENANT_A),
])
def test_identifier_tenant_must_match_metadata(resource_id, wrong_tenant):
    resource = replace(get_resource_by_id(resource_id), tenant_id=wrong_tenant)
    assert validate_resource_metadata(resource) is False


@pytest.mark.parametrize(("user_id", "tool_name", "resource_id", "expected"), [
    ("USER-A-001", "get_service_status", "SVC-A-001", True),
    ("USER-B-001", "get_incident_details", "INC-B-001", True),
    ("USER-A-004", "get_service_status", "SVC-B-001", False),
    ("USER-B-004", "get_incident_details", "INC-A-001", False),
    ("USER-A-001", "get_service_status", "INC-A-001", False),
    ("UNKNOWN", "get_service_status", "SVC-A-001", False),
    ("USER-A-001", "UNKNOWN", "SVC-A-001", False),
    ("USER-A-001", "get_service_status", "UNKNOWN", False),
])
def test_resource_authorization_checks_inputs_type_and_tenant(user_id, tool_name, resource_id, expected):
    assert is_resource_authorized(
        get_user_by_id(user_id), get_tool_definition(tool_name), get_resource_by_id(resource_id)
    ) is expected


@pytest.mark.parametrize(("user_id", "tool_name", "arguments"), [
    ("UNKNOWN", "get_service_status", {"service_id": "SVC-A-001"}),
    ("USER-A-001", "UNKNOWN", {"service_id": "SVC-A-001"}),
    ("USER-A-001", "get_service_status", {"service_id": "INC-A-001"}),
    ("USER-A-001", "get_service_status", {"service_id": "SVC-A-001", "extra": 1}),
])
def test_resource_resolution_rejects_invalid_requests_before_lookup(user_id, tool_name, arguments):
    with patch("src.concept_07_secure_tool_calling.resource_authorization.get_resource_by_id") as lookup:
        assert resolve_authorized_resource(get_user_by_id(user_id), get_tool_definition(tool_name), arguments) is None
    lookup.assert_not_called()


@pytest.mark.parametrize(("user_id", "tool_name", "argument_name", "resource_id", "expected"), [
    ("USER-A-001", "get_service_status", "service_id", "SVC-A-001", True),
    ("USER-B-001", "get_incident_details", "incident_id", "INC-B-001", True),
    ("USER-A-004", "get_service_status", "service_id", "SVC-B-001", False),
    ("USER-A-001", "get_service_status", "service_id", "SVC-A-999", False),
])
def test_resource_resolution_enforces_tenant_and_existence(user_id, tool_name, argument_name, resource_id, expected):
    result = resolve_authorized_resource(
        get_user_by_id(user_id), get_tool_definition(tool_name), {argument_name: resource_id},
    )
    assert result == (get_resource_by_id(resource_id) if expected else None)


@pytest.mark.parametrize("returned", [
    get_resource_by_id("SVC-A-002"),
    replace(get_resource_by_id("SVC-A-001"), tenant_id=TENANT_B),
    {"resource_id": "SVC-A-001"},
])
def test_resource_resolution_rejects_mismatched_or_malformed_repository_records(returned):
    with patch("src.concept_07_secure_tool_calling.resource_authorization.get_resource_by_id",
               return_value=returned) as lookup:
        assert resolve_authorized_resource(
            get_user_by_id("USER-A-001"), get_tool_definition("get_service_status"), {"service_id": "SVC-A-001"},
        ) is None
    lookup.assert_called_once_with("SVC-A-001")


def test_resource_resolution_denies_repository_exception():
    with patch("src.concept_07_secure_tool_calling.resource_authorization.get_resource_by_id",
               side_effect=RuntimeError("synthetic repository failure")):
        assert resolve_authorized_resource(
            get_user_by_id("USER-A-001"), get_tool_definition("get_service_status"), {"service_id": "SVC-A-001"},
        ) is None


@pytest.mark.parametrize("field", ["tenant_id", "name", "resource_type", "resource_id"])
def test_resource_authorization_rejects_missing_metadata(field):
    resource = get_resource_by_id("SVC-A-001")
    delattr(resource, field)
    assert is_resource_authorized(
        get_user_by_id("USER-A-005"), get_tool_definition("restart_service"), resource,
    ) is False


def test_invalid_tool_metadata_is_denied_even_for_valid_same_tenant_resource():
    tool = replace(get_tool_definition("restart_service"), requires_approval=False)
    assert is_resource_authorized(
        get_user_by_id("USER-A-005"), tool, get_resource_by_id("SVC-A-001"),
    ) is False


@pytest.mark.parametrize("returned", [None, get_resource_by_id("SVC-B-001"), object()])
def test_resolution_denies_missing_cross_tenant_or_non_resource_repository_response(returned):
    with patch("src.concept_07_secure_tool_calling.resource_authorization.get_resource_by_id",
               return_value=returned) as lookup:
        assert resolve_authorized_resource(
            get_user_by_id("USER-A-004"), get_tool_definition("get_service_status"), {"service_id": "SVC-A-001"},
        ) is None
    lookup.assert_called_once_with("SVC-A-001")


def test_missing_arguments_do_not_call_repository():
    with patch("src.concept_07_secure_tool_calling.resource_authorization.get_resource_by_id") as lookup:
        assert resolve_authorized_resource(
            get_user_by_id("USER-A-005"), get_tool_definition("restart_service"), {},
        ) is None
    lookup.assert_not_called()


def test_resource_scope_is_separate_from_roles_approvals_and_execution_and_leaves_inputs_unchanged():
    user = get_user_by_id("USER-A-005")
    tool = get_tool_definition("delete_customer_data")
    resource = get_resource_by_id("CUS-A-001")
    arguments = {"customer_id": resource.resource_id}
    before = deepcopy((user, tool, resource, arguments, get_all_resources()))
    assert tool.requires_approval is True
    assert is_tool_authorized(user, tool) is False
    unexpected_calls = []

    def track_calls(frame, event, arg):
        if event == "call":
            package, _, module = frame.f_globals.get("__name__", "").rpartition(".")
            if package == "src.concept_07_secure_tool_calling" and (
                module in {"approval", "executor", "tools"}
                or frame.f_code.co_name == "is_tool_authorized"
            ):
                unexpected_calls.append(frame.f_code.co_name)

    previous = sys.getprofile()
    sys.setprofile(track_calls)
    try:
        assert is_resource_authorized(user, tool, resource) is True
        assert resolve_authorized_resource(user, tool, arguments) == resource
    finally:
        sys.setprofile(previous)

    assert unexpected_calls == []
    assert (user, tool, resource, arguments, get_all_resources()) == before
