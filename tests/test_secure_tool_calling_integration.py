from dataclasses import replace
from importlib import import_module
from unittest.mock import Mock, patch

import pytest

from src.concept_07_secure_tool_calling import approval_repository, executor, tools
from src.concept_07_secure_tool_calling.approval_repository import ApprovalRepository, issue_approval
from src.concept_07_secure_tool_calling.models import ADMIN, TENANT_A, SUCCESS, ToolCallRequest, UserContext
from src.concept_07_secure_tool_calling.repository import get_resource_by_id, get_user_by_id


DEMO = import_module("examples.07_secure_tool_execution_demo")
NOW, EXPIRES = DEMO.NOW, DEMO.EXPIRES


@pytest.fixture
def restart_approval():
    repository = ApprovalRepository()
    return repository, DEMO.issue_restart(repository)


@pytest.mark.parametrize(("tool", "user", "key", "resource_id"), [
    ("get_service_status", "USER-A-001", "service_id", "SVC-A-001"),
    ("get_incident_details", "USER-B-002", "incident_id", "INC-B-001"),
    ("get_customer_details", "USER-B-005", "customer_id", "CUS-B-001"),
])
def test_registered_read_only_tools_validate_outputs_without_approval(tool, user, key, resource_id):
    repository = ApprovalRepository()
    entries = []
    handler = Mock(wraps=executor.get_tool_handler(tool))
    with patch.dict(executor._TOOL_HANDLERS, {tool: handler}), \
         patch.object(repository, "consume_approval", wraps=repository.consume_approval) as consume:
        result = executor.execute_tool_request(
            user, ToolCallRequest(tool, {key: resource_id}), repository, NOW, audit_sink=entries.append,
        )
    assert result.status == "SUCCESS" and result.data["resource_id"] == resource_id
    assert result.data["simulated"] is True
    handler.assert_called_once_with(get_resource_by_id(resource_id))
    consume.assert_not_called()
    assert entries[-2].stage == "OUTPUT_VALIDATION" and entries[-2].outcome == "ALLOW"
    assert entries[-1].outcome == "SUCCESS"
    assert resource_id not in repr(entries) and key not in repr(entries)


@pytest.mark.parametrize(("tool", "user", "approver", "key", "resource_id"), [
    ("restart_service", "USER-A-005", "USER-A-004", "service_id", "SVC-A-001"),
    ("rollback_deployment", "USER-B-003", "USER-B-004", "deployment_id", "DEP-B-001"),
    ("delete_customer_data", "USER-A-004", "USER-A-099", "customer_id", "CUS-A-001"),
])
def test_all_state_changing_tools_execute_only_after_consumption(tool, user, approver, key, resource_id):
    repository = ApprovalRepository()
    extra_admin = UserContext("USER-A-099", TENANT_A, {ADMIN})

    def isolated_user_lookup(user_id):
        return extra_admin if user_id == extra_admin.user_id else get_user_by_id(user_id)

    # Only issuance lookup is extended. The fixture has one admin per tenant.
    with patch.object(approval_repository, "get_user_by_id", side_effect=isolated_user_lookup):
        approval = issue_approval(repository, user, approver, tool, {key: resource_id}, EXPIRES, NOW)
    assert approval is not None
    original = executor.get_tool_handler(tool)

    def inspect_consumption(resource):
        assert repository.get_approval(approval.approval_id).consumed is True
        return original(resource)

    handler = Mock(side_effect=inspect_consumption)
    entries = []
    with patch.dict(executor._TOOL_HANDLERS, {tool: handler}):
        result = executor.execute_tool_request(
            user, ToolCallRequest(tool, {key: resource_id}), repository, NOW, approval.approval_id,
            audit_sink=entries.append,
        )
    assert result.status == SUCCESS and result.data["resource_id"] == resource_id
    assert result.data["outcome"] == "simulated_success"
    handler.assert_called_once_with(get_resource_by_id(resource_id))
    assert entries[-1].outcome == SUCCESS
    for sensitive in (resource_id, approval.approval_id, approval.arguments_digest):
        assert sensitive not in repr(entries)


@pytest.mark.parametrize(("identity", "request_object"), [
    ("UNKNOWN", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})),
    (None, ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})),
    (" ", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})),
    ("USER-A-003", {"tool_name": "restart_service"}),
    ("USER-A-003", ToolCallRequest.__new__(ToolCallRequest)),
    ("USER-A-003", ToolCallRequest(5, {})),
    ("USER-A-003", ToolCallRequest("unknown", {})),
    ("USER-A-001", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})),
    ("USER-A-003", ToolCallRequest("restart_service", {})),
    ("USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001", "secret": "synthetic"})),
    ("USER-A-003", ToolCallRequest("restart_service", {"service_id": 1})),
    ("USER-A-003", ToolCallRequest("restart_service", None)),
    ("USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-B-001"})),
    ("USER-A-004", ToolCallRequest("restart_service", {"service_id": "SVC-B-001"})),
    ("USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-999"})),
])
def test_pre_execution_denials_do_not_dispatch_or_consume(restart_approval, identity, request_object):
    repository, approval = restart_approval
    handlers = {name: Mock(wraps=handler) for name, handler in executor._TOOL_HANDLERS.items()}
    with patch.dict(executor._TOOL_HANDLERS, handlers):
        result = executor.execute_tool_request(identity, request_object, repository, NOW, approval.approval_id)
    assert result.status == "BLOCKED" and result.data is None
    assert all(handler.call_count == 0 for handler in handlers.values())
    assert repository.get_approval(approval.approval_id).consumed is False


@pytest.mark.parametrize("missing", [True, False])
def test_unavailable_handler_does_not_consume_approval(restart_approval, missing):
    repository, approval = restart_approval
    handlers = {name: Mock(wraps=handler) for name, handler in executor._TOOL_HANDLERS.items()}
    if missing:
        del handlers["restart_service"]
    else:
        handlers["restart_service"] = object()
    with patch.dict(executor._TOOL_HANDLERS, handlers, clear=True):
        result = executor.execute_tool_request(
            "USER-A-003", ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}),
            repository, NOW, approval.approval_id,
        )
    assert result.status == "ERROR" and result.data is None
    assert all(handler.call_count == 0 for handler in handlers.values() if isinstance(handler, Mock))
    assert repository.get_approval(approval.approval_id).consumed is False


@pytest.mark.parametrize(("kind", "status"), [
    ("missing", "APPROVAL_REQUIRED"), ("unknown", "BLOCKED"), ("expired", "BLOCKED"),
    ("other user", "BLOCKED"), ("other tenant", "BLOCKED"), ("other tool", "BLOCKED"),
    ("other arguments", "BLOCKED"), ("consumed", "BLOCKED"),
])
def test_approval_denials_never_invoke_the_handler(restart_approval, kind, status):
    repository, approval = restart_approval
    approval_id = approval.approval_id
    user, tool = "USER-A-003", "restart_service"
    arguments = {"service_id": "SVC-A-001"}
    now = NOW
    if kind == "missing":
        approval_id = None
    elif kind == "unknown":
        approval_id = "UNKNOWN"
    elif kind == "expired":
        now = EXPIRES
    elif kind == "other user":
        user = "USER-A-005"
    elif kind == "other tenant":
        user, arguments = "USER-B-003", {"service_id": "SVC-B-001"}
    elif kind == "other tool":
        tool, arguments = "rollback_deployment", {"deployment_id": "DEP-A-001"}
    elif kind == "other arguments":
        arguments = {"service_id": "SVC-A-002"}
    elif kind == "consumed":
        first = executor.execute_tool_request(user, ToolCallRequest(tool, arguments), repository, now, approval_id)
        assert first.status == SUCCESS

    handler = Mock(wraps=executor.get_tool_handler(tool))
    with patch.dict(executor._TOOL_HANDLERS, {tool: handler}):
        result = executor.execute_tool_request(user, ToolCallRequest(tool, arguments), repository, now, approval_id)
    assert result.status == status and result.data is None
    handler.assert_not_called()
    assert repository.get_approval(approval.approval_id).consumed is (kind == "consumed")


@pytest.mark.parametrize("failure", [
    "handler exception", "malformed result", "unexpected fields", "sensitive output",
    "wrong identifier", "mutated resource", "output validator exception", "post-execution audit failure",
])
def test_failures_after_invocation_return_safe_error_and_never_retry(restart_approval, failure):
    repository, approval = restart_approval
    request = ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})
    marker = "private-synthetic-credential"
    entries = []

    def handler(resource):
        raw = tools.restart_service(resource)
        if failure == "handler exception":
            raise RuntimeError(marker)
        if failure == "malformed result":
            return {"message": marker}
        if failure == "unexpected fields":
            return replace(raw, data={**raw.data, "extra": "unexpected"})
        if failure == "sensitive output":
            return replace(raw, message=f"password={marker}")
        if failure == "wrong identifier":
            return replace(raw, data={**raw.data, "resource_id": "SVC-A-002"})
        if failure == "mutated resource":
            resource.resource_id = "SVC-A-002"
            return tools.restart_service(resource)
        return raw

    def audit(entry):
        entries.append(entry)
        if failure == "post-execution audit failure" and (entry.stage, entry.outcome) == ("EXECUTION", "COMPLETE"):
            raise RuntimeError(marker)

    counted = Mock(side_effect=handler)
    original_validator = executor.validate_tool_output

    def validate(*args):
        if failure == "output validator exception":
            raise RuntimeError(marker)
        return original_validator(*args)

    with patch.dict(executor._TOOL_HANDLERS, {"restart_service": counted}), \
         patch.object(executor, "validate_tool_output", side_effect=validate):
        result = executor.execute_tool_request(
            "USER-A-003", request, repository, NOW, approval.approval_id, audit_sink=audit,
        )
        assert result.status == "ERROR" and result.data is None
        assert marker not in repr((result, entries))
        assert repository.get_approval(approval.approval_id).consumed is True
        replay = executor.execute_tool_request("USER-A-003", request, repository, NOW, approval.approval_id)

    assert replay.status == "BLOCKED"
    counted.assert_called_once()
    assert get_resource_by_id("SVC-A-001").resource_id == "SVC-A-001"


@pytest.mark.parametrize("tenant", ["A", "B"])
def test_concurrent_requests_allow_exactly_one_handler_invocation(tenant):
    statuses, calls, consumed = DEMO.concurrent_trial(tenant)
    assert statuses.count("SUCCESS") == 1
    assert statuses.count("BLOCKED") == 7
    assert calls == 1 and consumed is True


def test_mutation_after_argument_validation_does_not_change_authorization_or_approval_binding(restart_approval):
    repository, approval = restart_approval
    request = ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})
    handler = Mock(wraps=tools.restart_service)

    def mutate_original(entry):
        if entry.stage == "ARGUMENT_VALIDATION":
            request.arguments["service_id"] = "SVC-B-001"

    with patch.dict(executor._TOOL_HANDLERS, {"restart_service": handler}):
        result = executor.execute_tool_request(
            "USER-A-003", request, repository, NOW, approval.approval_id, audit_sink=mutate_original,
        )
    assert request.arguments == {"service_id": "SVC-B-001"}
    assert result.status == "SUCCESS" and result.data["resource_id"] == "SVC-A-001"
    handler.assert_called_once_with(get_resource_by_id("SVC-A-001"))
    assert repository.get_approval(approval.approval_id).consumed is True
