from dataclasses import replace

import pytest

from src.concept_07_secure_tool_calling import tools
from src.concept_07_secure_tool_calling.models import ERROR, SUCCESS, ToolExecutionResult
from src.concept_07_secure_tool_calling.output_validation import validate_tool_output
from src.concept_07_secure_tool_calling.repository import get_resource_by_id


@pytest.mark.parametrize(("handler", "resource_id"), [
    (tools.get_service_status, "SVC-A-001"),
    (tools.get_incident_details, "INC-A-001"),
    (tools.get_customer_details, "CUS-A-001"),
    (tools.restart_service, "SVC-A-001"),
    (tools.rollback_deployment, "DEP-A-001"),
    (tools.delete_customer_data, "CUS-A-001"),
])
def test_all_handler_outputs_match_closed_contract(handler, resource_id):
    result = handler(get_resource_by_id(resource_id))
    checked = validate_tool_output(handler.__name__, resource_id, result)
    assert checked == result
    assert checked is not result and checked.data is not result.data


@pytest.mark.parametrize("changes", [
    {"status": "BLOCKED"}, {"status": None}, {"message": 1},
    {"message": "password=SyntheticFixture"}, {"data": []}, {"data": None},
    {"data": {"resource_id": "SVC-A-001", "simulated": 1, "health": "healthy"}},
    {"data": {"resource_id": "SVC-A-001", "simulated": False, "health": "healthy"}},
    {"data": {"resource_id": "SVC-B-001", "simulated": True, "health": "healthy"}},
    {"data": {"resource_id": "SVC-A-001", "simulated": True, "health": {"value": "healthy"}}},
    {"data": {"resource_id": "SVC-A-001", "simulated": True, "health": "qa@example.test"}},
    {"data": {"resource_id": "SVC-A-001", "simulated": True, "health": "unrecognized"}},
    {"data": {"resource_id": "SVC-A-001", "simulated": True, "health": "healthy", "key": "synthetic"}},
])
def test_output_validation_rejects_malformed_or_out_of_contract_results(changes):
    result = tools.get_service_status(get_resource_by_id("SVC-A-001"))
    assert validate_tool_output("get_service_status", "SVC-A-001", replace(result, **changes)) is None


def test_malformed_results_and_unsafe_handler_errors_are_rejected():
    assert validate_tool_output("get_service_status", "SVC-A-001", None) is None
    assert validate_tool_output("get_service_status", "SVC-A-001", {"status": SUCCESS}) is None
    malformed = ToolExecutionResult.__new__(ToolExecutionResult)
    assert validate_tool_output("get_service_status", "SVC-A-001", malformed) is None
    unsafe = ToolExecutionResult(ERROR, "password=SyntheticFixture", None)
    assert validate_tool_output("get_service_status", "SVC-A-001", unsafe) is None
    safe = ToolExecutionResult(ERROR, "Invalid resource for this tool.", None)
    assert validate_tool_output("get_service_status", "SVC-A-001", safe) == ToolExecutionResult(
        ERROR, "Tool request could not be completed.", None,
    )
