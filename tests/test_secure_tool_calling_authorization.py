from dataclasses import replace
from importlib import import_module

import pytest

from src.concept_07_secure_tool_calling.authorization import (
    is_tool_authorized, validate_tool_definition, validate_user_context,
)
from src.concept_07_secure_tool_calling.models import SUPPORT, UserContext
from src.concept_07_secure_tool_calling.repository import get_all_users
from src.concept_07_secure_tool_calling.tool_registry import get_all_tools, get_tool_definition


@pytest.mark.parametrize("user", get_all_users(), ids=lambda user: user.user_id)
def test_fixture_identities_are_valid(user):
    assert validate_user_context(user) is True


@pytest.mark.parametrize("user", [None, {}, "USER-A-001"])
def test_non_user_context_is_rejected(user):
    assert validate_user_context(user) is False


@pytest.mark.parametrize("field", ["user_id", "tenant_id", "roles"])
def test_missing_required_field_is_rejected(field):
    user = get_all_users()[0]
    delattr(user, field)
    assert validate_user_context(user) is False


@pytest.mark.parametrize(("field", "value"), [
    ("user_id", ""), ("user_id", " \t\n"), ("user_id", 1),
    ("tenant_id", None), ("tenant_id", "UNKNOWN"), ("tenant_id", []),
    ("roles", None), ("roles", set()), ("roles", [SUPPORT]),
    ("roles", frozenset({SUPPORT})), ("roles", {SUPPORT, "UNKNOWN"}), ("roles", {1}),
])
def test_malformed_fields_are_rejected(field, value):
    user: UserContext = replace(get_all_users()[0], **{field: value})
    assert validate_user_context(user) is False


@pytest.mark.parametrize("tool", get_all_tools(), ids=lambda tool: tool.name)
def test_registry_tool_definitions_are_valid(tool):
    assert validate_tool_definition(tool) is True


@pytest.mark.parametrize("tool", [None, {}, "get_service_status"])
def test_non_tool_definition_is_rejected(tool):
    assert validate_tool_definition(tool) is False


@pytest.mark.parametrize("field", [
    "name", "description", "allowed_roles", "risk_level", "read_only",
    "requires_approval", "resource_type", "argument_schema",
])
def test_missing_tool_field_is_rejected(field):
    tool = get_tool_definition("get_service_status")
    delattr(tool, field)
    assert validate_tool_definition(tool) is False


@pytest.mark.parametrize(("field", "value"), [
    ("name", " \t"), ("name", 1), ("description", ""), ("description", None),
    ("allowed_roles", set()), ("allowed_roles", [SUPPORT]), ("allowed_roles", {SUPPORT, "UNKNOWN"}),
    ("risk_level", "UNKNOWN"), ("risk_level", []), ("read_only", 1),
    ("requires_approval", 0), ("resource_type", "UNKNOWN"), ("resource_type", []),
    ("argument_schema", {}), ("argument_schema", ["schema"]),
])
def test_malformed_tool_field_is_rejected(field, value):
    tool = replace(get_tool_definition("get_service_status"), **{field: value})
    assert validate_tool_definition(tool) is False


@pytest.mark.parametrize(("user_index", "tool_name", "expected"), [
    (0, "get_customer_details", True),
    (0, "restart_service", False),
    (4, "restart_service", True),
    (4, "delete_customer_data", False),
])
def test_tool_authorization_requires_at_least_one_allowed_role(user_index, tool_name, expected):
    assert is_tool_authorized(get_all_users()[user_index], get_tool_definition(tool_name)) is expected


def test_tool_authorization_denies_invalid_metadata_even_when_roles_overlap():
    user = get_all_users()[0]
    tool = get_tool_definition("get_service_status")
    assert is_tool_authorized(replace(user, tenant_id="UNKNOWN"), tool) is False
    assert is_tool_authorized(user, replace(tool, argument_schema={})) is False


EXPECTED_ROLES_BY_TOOL = import_module(
    "examples.07_tool_authorization_demo"
).EXPECTED_ROLES_BY_TOOL


@pytest.mark.parametrize("user", get_all_users(), ids=lambda user: user.user_id)
@pytest.mark.parametrize("tool_name", EXPECTED_ROLES_BY_TOOL)
def test_authorization_matches_documented_matrix(user, tool_name):
    expected = bool(user.roles & EXPECTED_ROLES_BY_TOOL[tool_name])
    assert is_tool_authorized(user, get_tool_definition(tool_name)) is expected


@pytest.mark.parametrize(("read_only", "requires_approval", "expected"), [
    (True, False, True),
    (True, True, True),
    (False, True, True),
    (False, False, False),
])
def test_tool_definition_approval_flag_combinations(read_only, requires_approval, expected):
    tool = replace(get_tool_definition("restart_service"),
                   read_only=read_only, requires_approval=requires_approval)
    assert validate_tool_definition(tool) is expected


def test_tool_authorization_denies_state_changing_definition_without_approval_requirement():
    operator = next(user for user in get_all_users() if user.user_id == "USER-A-003")
    tool = replace(get_tool_definition("restart_service"), requires_approval=False)
    assert is_tool_authorized(operator, tool) is False


def test_admin_has_no_implicit_role_bypass():
    admin = next(user for user in get_all_users() if user.user_id == "USER-A-004")
    support_only = replace(get_tool_definition("get_customer_details"), allowed_roles={SUPPORT})
    assert validate_tool_definition(support_only) is True
    assert is_tool_authorized(admin, support_only) is False


def test_authorization_denies_missing_identity_or_unknown_registry_entry():
    user = get_all_users()[0]
    tool = get_tool_definition("get_service_status")
    assert is_tool_authorized(None, tool) is False
    assert is_tool_authorized(user, get_tool_definition("never_registered")) is False
