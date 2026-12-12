from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

import pytest

from src.concept_07_secure_tool_calling import repository, tools
from src.concept_07_secure_tool_calling.models import ERROR, SUCCESS, TENANT_B, ToolExecutionResult


CASES = (
    (tools.get_service_status, "SVC-A-001", {"health": "healthy"}),
    (tools.get_incident_details, "INC-A-001", {"severity": "medium", "status": "investigating"}),
    (tools.get_customer_details, "CUS-A-001", {"account_status": "active"}),
    (tools.restart_service, "SVC-B-001", {"operation": "restart", "outcome": "simulated_success"}),
    (tools.rollback_deployment, "DEP-B-001", {"operation": "rollback", "outcome": "simulated_success"}),
    (tools.delete_customer_data, "CUS-B-001", {"operation": "delete_customer_data", "outcome": "simulated_success"}),
)


@pytest.mark.parametrize(("handler", "resource_id", "fields"), CASES, ids=[item[0].__name__ for item in CASES])
def test_handler_returns_only_deterministic_synthetic_fields(handler, resource_id, fields):
    resource = repository.get_resource_by_id(resource_id)
    resource.name = "Private synthetic name fixture"
    before = deepcopy(resource)
    result = handler(resource)

    assert result.status == SUCCESS
    assert result.data == {"resource_id": resource_id, "simulated": True, **fields}
    assert "Private synthetic name" not in repr(result)
    assert "simulat" in result.message.lower() or "synthetic" in result.message.lower()
    assert result == handler(resource)
    assert resource == before


@pytest.mark.parametrize(("handler", "resource_id", "fields"), CASES, ids=[item[0].__name__ for item in CASES])
def test_handlers_reject_wrong_type_and_invalid_metadata_with_fixed_error(handler, resource_id, fields):
    resource = repository.get_resource_by_id(resource_id)
    wrong_type = repository.get_resource_by_id("INC-A-001" if resource.resource_type == "SERVICE" else "SVC-A-001")
    missing_field = deepcopy(resource)
    del missing_field.name
    for invalid in (
        None, wrong_type, missing_field,
        replace(resource, name=" "),
        replace(resource, resource_id="private-invalid-fixture"),
        replace(resource, tenant_id=TENANT_B if resource.tenant_id != TENANT_B else "TENANT_A"),
    ):
        assert handler(invalid) == ToolExecutionResult(ERROR, "Invalid resource for this tool.", None)


def test_handlers_leave_fixtures_unchanged_and_make_no_external_calls():
    before = repository.get_all_resources()
    inputs = [repository.get_resource_by_id(resource_id) for _, resource_id, _ in CASES]

    with ExitStack() as stack:
        calls = [
            stack.enter_context(patch(target, side_effect=AssertionError("Unexpected external operation")))
            for target in (
                "socket.socket", "socket.create_connection", "sqlite3.connect",
                "subprocess.Popen", "os.system",
                "src.concept_07_secure_tool_calling.repository.get_resource_by_id",
            )
        ]
        for (handler, _, _), resource in zip(CASES, inputs, strict=True):
            assert handler(resource).status == SUCCESS
        for call in calls:
            call.assert_not_called()

    assert repository.get_all_resources() == before
