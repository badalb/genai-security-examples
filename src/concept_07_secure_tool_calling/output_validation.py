"""Closed output contracts for the internal simulated handlers."""

from src.concept_03_sensitive_data.guardrails import apply_output_guardrail

from .models import ERROR, SUCCESS, ToolExecutionResult


_SUCCESS_OUTPUTS = {
    "get_service_status": ("Synthetic service status.", {"health": "healthy"}),
    "get_incident_details": ("Synthetic incident details.", {"severity": "medium", "status": "investigating"}),
    "get_customer_details": ("Synthetic customer details.", {"account_status": "active"}),
    "restart_service": ("Service restart simulated.", {"operation": "restart", "outcome": "simulated_success"}),
    "rollback_deployment": (
        "Deployment rollback simulated.", {"operation": "rollback", "outcome": "simulated_success"},
    ),
    "delete_customer_data": (
        "Customer data deletion simulated.", {"operation": "delete_customer_data", "outcome": "simulated_success"},
    ),
}


def validate_tool_output(
    tool_name: str, authorized_resource_id: str, result: object,
) -> ToolExecutionResult | None:
    """Return a fresh safe result for a supported handler response, or None."""
    if tool_name not in _SUCCESS_OUTPUTS or not isinstance(result, ToolExecutionResult):
        return None

    status = getattr(result, "status", None)
    message = getattr(result, "message", None)
    data = getattr(result, "data", None)
    if type(status) is not str or type(message) is not str or not hasattr(result, "data"):
        return None
    if status == ERROR:
        if data is None and message == "Invalid resource for this tool.":
            return ToolExecutionResult(ERROR, "Tool request could not be completed.", None)
        return None
    if status != SUCCESS or type(data) is not dict:
        return None

    expected_message, extra_fields = _SUCCESS_OUTPUTS[tool_name]
    expected = {"resource_id": authorized_resource_id, "simulated": True, **extra_fields}
    snapshot = data.copy()
    if message != expected_message or snapshot.keys() != expected.keys():
        return None
    if any(type(snapshot[key]) is not type(value) or snapshot[key] != value
           for key, value in expected.items()):
        return None

    # These contracts admit only a validated resource ID, fixed strings and a
    # boolean. Apply the shared output policy as a further check on text.
    for text in (message, *(value for value in snapshot.values() if isinstance(value, str))):
        guarded = apply_output_guardrail(text)
        if guarded.action != "ALLOW" or guarded.sanitized_text != text:
            return None
    return ToolExecutionResult(SUCCESS, message, snapshot)
