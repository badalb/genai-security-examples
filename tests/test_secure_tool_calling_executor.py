from dataclasses import replace
from unittest.mock import patch

import pytest

from src.concept_07_secure_tool_calling import executor, tools
from src.concept_07_secure_tool_calling.executor import get_tool_handler, resolve_execution_context
from src.concept_07_secure_tool_calling.models import SUCCESS, ToolCallRequest, ToolExecutionResult
from src.concept_07_secure_tool_calling.repository import get_resource_by_id, get_user_by_id
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


@pytest.mark.parametrize("handler", [
    tools.get_service_status, tools.get_incident_details, tools.get_customer_details,
    tools.restart_service, tools.rollback_deployment, tools.delete_customer_data,
])
def test_lookup_returns_registered_callable(handler):
    assert get_tool_handler(handler.__name__) is handler


@pytest.mark.parametrize("name", [
    None, 42, [], b"get_service_status", "", "unknown", "GET_SERVICE_STATUS",
    "get_service_status ", "tools.get_service_status", "__dict__", "_synthetic_result",
])
def test_lookup_rejects_invalid_and_unregistered_names(name):
    assert get_tool_handler(name) is None


def test_execution_context_resolves_authoritative_user_and_tool():
    user_id = "USER-A-003"
    name = "restart_service"
    assert resolve_execution_context(user_id, ToolCallRequest(name, {})) == (
        get_user_by_id(user_id), get_tool_definition(name),
    )


@pytest.mark.parametrize(("user_id", "request_object"), [
    (None, ToolCallRequest("restart_service", {})),
    (" \t", ToolCallRequest("restart_service", {})),
    ("USER-A-003", {"tool_name": "restart_service"}),
    ("USER-A-003", ToolCallRequest.__new__(ToolCallRequest)),
    ("USER-A-003", ToolCallRequest(" ", {})),
    ("USER-A-003", ToolCallRequest(123, {})),
])
def test_invalid_execution_context_inputs_skip_lookups(user_id, request_object):
    with patch.object(executor, "get_user_by_id") as users, \
         patch.object(executor, "get_tool_definition") as registry:
        assert resolve_execution_context(user_id, request_object) is None
    users.assert_not_called()
    registry.assert_not_called()


@pytest.mark.parametrize(("user_id", "tool_name"), [
    ("UNKNOWN", "restart_service"), ("USER-A-003", "UNKNOWN"),
    ("USER-A-003 ", "restart_service"), ("USER-A-003", "RESTART_SERVICE"),
])
def test_execution_context_requires_exact_known_identifiers(user_id, tool_name):
    assert resolve_execution_context(user_id, ToolCallRequest(tool_name, {})) is None


@pytest.mark.parametrize(("dependency", "record"), [
    ("get_user_by_id", get_user_by_id("USER-B-003")),
    ("get_user_by_id", replace(get_user_by_id("USER-A-003"), roles=set())),
    ("get_tool_definition", get_tool_definition("get_service_status")),
    ("get_tool_definition", replace(get_tool_definition("restart_service"), argument_schema={})),
])
def test_execution_context_rejects_mismatched_or_malformed_metadata(dependency, record):
    with patch.object(executor, dependency, return_value=record):
        assert resolve_execution_context("USER-A-003", ToolCallRequest("restart_service", {})) is None


@pytest.mark.parametrize("dependency", ["get_user_by_id", "get_tool_definition"])
def test_execution_context_fails_closed_on_lookup_errors(dependency):
    with patch.object(executor, dependency, side_effect=RuntimeError("synthetic lookup failure")):
        assert resolve_execution_context("USER-A-003", ToolCallRequest("restart_service", {})) is None


def test_execution_authorization_returns_the_authorized_resource():
    resource = executor.authorize_execution_request(
        get_user_by_id("USER-A-003"), get_tool_definition("restart_service"), {"service_id": "SVC-A-001"},
    )
    assert resource is not None
    assert resource.resource_id == "SVC-A-001"


def test_execution_authorization_stops_before_arguments_on_role_denial():
    with patch.object(executor, "validate_tool_arguments") as validate, \
         patch.object(executor, "resolve_authorized_resource") as resolve:
        assert executor.authorize_execution_request(
            get_user_by_id("USER-A-001"), get_tool_definition("restart_service"), {"service_id": "SVC-A-001"},
        ) is None
    validate.assert_not_called()
    resolve.assert_not_called()


def test_execution_authorization_stops_before_resolution_on_invalid_arguments():
    with patch.object(executor, "resolve_authorized_resource") as resolve:
        assert executor.authorize_execution_request(
            get_user_by_id("USER-A-003"), get_tool_definition("restart_service"), {"service_id": "INC-A-001"},
        ) is None
    resolve.assert_not_called()


@pytest.mark.parametrize("resource_id", ["SVC-B-001", "SVC-A-999"])
def test_execution_authorization_denies_cross_tenant_and_missing_resources(resource_id):
    assert executor.authorize_execution_request(
        get_user_by_id("USER-A-004"), get_tool_definition("restart_service"), {"service_id": resource_id},
    ) is None


@pytest.fixture
def execution_approval():
    from datetime import datetime, timedelta, timezone

    from src.concept_07_secure_tool_calling.approval_repository import ApprovalRepository, issue_approval

    now = datetime(2030, 1, 1, tzinfo=timezone.utc)
    repository = ApprovalRepository()
    approval = issue_approval(
        repository, "USER-A-003", "USER-A-004", "restart_service",
        {"service_id": "SVC-A-001"}, now + timedelta(minutes=5), now,
    )
    assert approval is not None
    return repository, approval, now


def test_read_only_execution_does_not_consume_approval(execution_approval):
    repository, _, now = execution_approval
    with patch.object(repository, "consume_approval") as consume:
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("get_service_status", {"service_id": "SVC-A-001"}),
            repository, now,
        )
    assert result.status == "SUCCESS" and result.data["resource_id"] == "SVC-A-001"
    consume.assert_not_called()


@pytest.mark.parametrize(("user_id", "arguments"), [
    ("UNKNOWN", {"service_id": "SVC-A-001"}),
    ("USER-A-001", {"service_id": "SVC-A-001"}),
    ("USER-A-003", {"service_id": "SVC-B-001"}),
    ("USER-A-003", {"service_id": "SVC-A-999"}),
    ("USER-A-003", {"service_id": "SVC-A-001", "extra": True}),
    ("USER-A-003", None),
])
def test_execution_denial_stops_before_handler_lookup_or_approval(execution_approval, user_id, arguments):
    repository, approval, now = execution_approval
    with patch.object(executor, "get_tool_handler") as handler, \
         patch.object(repository, "consume_approval") as consume:
        result = executor.execute_tool_request(
            user_id, ToolCallRequest("restart_service", arguments), repository, now, approval.approval_id,
        )
    assert result.status == "BLOCKED" and result.data is None
    handler.assert_not_called()
    consume.assert_not_called()


@pytest.mark.parametrize(("approval_id", "expected"), [(None, "APPROVAL_REQUIRED"), ("unknown", "BLOCKED")])
def test_state_changing_execution_requires_valid_approval(execution_approval, approval_id, expected):
    repository, _, now = execution_approval
    with patch.object(executor, "get_tool_handler") as lookup:
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
            repository, now, approval_id,
        )
    assert result.status == expected and result.data is None
    lookup.assert_called_once_with("restart_service")
    lookup.return_value.assert_not_called()


def test_missing_handler_does_not_consume_valid_approval(execution_approval):
    repository, approval, now = execution_approval
    with patch.object(executor, "get_tool_handler", return_value=None):
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
            repository, now, approval.approval_id,
        )
    assert result.status == "ERROR"
    assert repository.get_approval(approval.approval_id).consumed is False


def test_approval_is_consumed_before_handler_and_cannot_be_replayed(execution_approval):
    repository, approval, now = execution_approval
    request = ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})

    def observe(resource):
        assert repository.get_approval(approval.approval_id).consumed is True
        return tools.restart_service(resource)

    with patch.object(executor, "get_tool_handler") as lookup:
        lookup.return_value.side_effect = observe
        first = executor.execute_tool_request("USER-A-003", request, repository, now, approval.approval_id)
        second = executor.execute_tool_request("USER-A-003", request, repository, now, approval.approval_id)
    assert first.status == "SUCCESS"
    assert second.status == "BLOCKED"
    lookup.return_value.assert_called_once()


def test_handler_exception_returns_safe_error_and_retains_consumption(execution_approval):
    repository, approval, now = execution_approval
    with patch.object(executor, "get_tool_handler") as lookup:
        lookup.return_value.side_effect = RuntimeError("private synthetic error")
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
            repository, now, approval.approval_id,
        )
    assert result.status == "ERROR" and result.data is None
    assert "private synthetic error" not in repr(result)
    assert repository.get_approval(approval.approval_id).consumed is True


def test_request_argument_changes_cannot_rebind_resource_to_another_approval(execution_approval):
    repository, approval, now = execution_approval
    request = ToolCallRequest("restart_service", {"service_id": "SVC-A-002"})
    original = executor.authorize_execution_request

    def authorize_then_mutate(user, tool, arguments, *, audit=None):
        resource = original(user, tool, arguments, audit=audit)
        request.arguments["service_id"] = "SVC-A-001"
        return resource

    with patch.object(executor, "authorize_execution_request", side_effect=authorize_then_mutate), \
         patch.object(executor, "get_tool_handler") as lookup:
        result = executor.execute_tool_request("USER-A-003", request, repository, now, approval.approval_id)
    assert result.status == "BLOCKED"
    assert repository.get_approval(approval.approval_id).consumed is False
    lookup.return_value.assert_not_called()


def test_success_audit_records_each_stage_without_call_arguments_or_approval_id(execution_approval):
    repository, approval, now = execution_approval
    entries = []
    result = executor.execute_tool_request(
        "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
        repository, now, approval.approval_id, audit_sink=entries.append,
    )
    assert result.status == "SUCCESS"
    assert [entry.stage for entry in entries] == [
        "CONTEXT_RESOLUTION", "TOOL_AUTHORIZATION", "ARGUMENT_VALIDATION",
        "RESOURCE_AUTHORIZATION", "HANDLER_RESOLUTION", "APPROVAL", "APPROVAL",
        "EXECUTION", "EXECUTION", "OUTPUT_VALIDATION", "OUTCOME",
    ]
    assert all(entry.user_id == "USER-A-003" and entry.tool_name == "restart_service" for entry in entries)
    for confidential in ("SVC-A-001", "service_id", approval.approval_id, approval.arguments_digest):
        assert confidential not in repr(entries)
    assert not hasattr(result, "audit_entries")


def test_denied_context_audit_does_not_copy_untrusted_identifiers(execution_approval):
    repository, _, now = execution_approval
    entries = []
    result = executor.execute_tool_request(
        "private-user-fixture", ToolCallRequest("private-tool-fixture", {"password": "private-value"}),
        repository, now, audit_sink=entries.append,
    )
    assert result.status == "BLOCKED"
    assert [(entry.stage, entry.outcome) for entry in entries] == [
        ("CONTEXT_RESOLUTION", "DENY"), ("OUTCOME", "BLOCKED"),
    ]
    assert all(entry.user_id == entry.tool_name == "UNKNOWN" for entry in entries)
    assert "private" not in repr(entries)


def test_unexpected_handler_output_is_not_released_and_approval_stays_consumed(execution_approval):
    repository, approval, now = execution_approval
    entries = []

    def altered_handler(resource):
        resource.resource_id = "SVC-B-001"
        return tools.restart_service(get_resource_by_id("SVC-B-001"))

    with patch.object(executor, "get_tool_handler", return_value=altered_handler):
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
            repository, now, approval.approval_id, audit_sink=entries.append,
        )
    assert result.status == "ERROR" and result.data is None
    assert ("OUTPUT_VALIDATION", "DENY") in [(entry.stage, entry.outcome) for entry in entries]
    assert repository.get_approval(approval.approval_id).consumed is True


@pytest.mark.parametrize("raw_result", [
    {"password": "SyntheticFixture"},
    ToolExecutionResult(SUCCESS, "password=SyntheticFixture", None),
])
def test_rejected_output_is_excluded_from_response_and_audit(execution_approval, raw_result):
    repository, approval, now = execution_approval
    entries = []
    with patch.object(executor, "get_tool_handler", return_value=lambda resource: raw_result):
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
            repository, now, approval.approval_id, audit_sink=entries.append,
        )
    assert result.status == "ERROR" and result.data is None
    assert "SyntheticFixture" not in repr((result, entries))
    assert entries[-1].reason == "OUTPUT_REJECTED"
    assert repository.get_approval(approval.approval_id).consumed is True


def test_non_callable_handler_does_not_consume_approval(execution_approval):
    repository, approval, now = execution_approval
    with patch.object(executor, "get_tool_handler", return_value=object()), \
         patch.object(repository, "consume_approval", wraps=repository.consume_approval) as consume:
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
            repository, now, approval.approval_id,
        )
    assert result.status == "ERROR"
    consume.assert_not_called()


@pytest.mark.parametrize(("stage", "outcome", "calls", "consumed"), [
    ("HANDLER_RESOLUTION", "ALLOW", 0, False),
    ("EXECUTION", "START", 0, True),
    ("EXECUTION", "COMPLETE", 1, True),
    ("OUTPUT_VALIDATION", "ALLOW", 1, True),
    ("OUTCOME", "SUCCESS", 1, True),
])
def test_audit_failure_never_causes_unauthorized_execution_or_retries(
    execution_approval, stage, outcome, calls, consumed,
):
    repository, approval, now = execution_approval

    def failing_audit(entry):
        if (entry.stage, entry.outcome) == (stage, outcome):
            raise RuntimeError("private audit failure")

    with patch.object(executor, "get_tool_handler") as lookup:
        lookup.return_value.side_effect = tools.restart_service
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
            repository, now, approval.approval_id, audit_sink=failing_audit,
        )
    assert result.status == "ERROR" and result.data is None
    assert "private audit failure" not in repr(result)
    assert lookup.return_value.call_count == calls
    assert repository.get_approval(approval.approval_id).consumed is consumed
