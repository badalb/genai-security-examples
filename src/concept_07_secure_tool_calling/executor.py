"""Internal lookup and authorization for simulated tool requests."""

from collections.abc import Callable
from datetime import datetime
import logging
import re

from . import tools
from .approval_repository import ApprovalRepository
from .argument_validator import validate_tool_arguments
from .authorization import is_tool_authorized, validate_tool_definition, validate_user_context
from .models import (
    APPROVAL_REQUIRED, BLOCKED, ERROR, Resource, ToolAuditEntry, ToolCallRequest, ToolDefinition,
    ToolExecutionResult, UserContext,
)
from .output_validation import validate_tool_output
from .repository import get_user_by_id
from .resource_authorization import resolve_authorized_resource
from .tool_registry import get_tool_definition


ToolHandler = Callable[[Resource], ToolExecutionResult]
AuditDecision = Callable[[str, str, str], None]
_AUDIT_LOGGER = logging.getLogger(f"{__name__}.audit")

_TOOL_HANDLERS: dict[str, ToolHandler] = {
    "get_service_status": tools.get_service_status,
    "get_incident_details": tools.get_incident_details,
    "get_customer_details": tools.get_customer_details,
    "restart_service": tools.restart_service,
    "rollback_deployment": tools.rollback_deployment,
    "delete_customer_data": tools.delete_customer_data,
}


def get_tool_handler(tool_name: str) -> ToolHandler | None:
    """Return the handler registered under the exact tool name."""
    if not isinstance(tool_name, str):
        return None
    return _TOOL_HANDLERS.get(tool_name)


def resolve_execution_context(
    user_id: str,
    request: ToolCallRequest
) -> tuple[UserContext, ToolDefinition] | None:
    """Resolve and verify authoritative identity and tool metadata."""
    if not isinstance(user_id, str) or not user_id.strip() or not isinstance(request, ToolCallRequest):
        return None

    tool_name = getattr(request, "tool_name", None)
    if not isinstance(tool_name, str) or not tool_name.strip():
        return None

    try:
        user = get_user_by_id(user_id)
        tool = get_tool_definition(tool_name)
        if (
            not validate_user_context(user)
            or not validate_tool_definition(tool)
            or user.user_id != user_id
            or tool.name != tool_name
        ):
            return None
    except Exception:
        return None

    return user, tool


def authorize_execution_request(
    user: UserContext, tool: ToolDefinition, arguments: dict, *, audit: AuditDecision | None = None,
) -> Resource | None:
    """Check role and arguments before resolving the authorized resource."""
    allowed = is_tool_authorized(user, tool)
    if audit is not None:
        audit("TOOL_AUTHORIZATION", "ALLOW" if allowed else "DENY", "ROLE_MATCH" if allowed else "ROLE_DENIED")
    if not allowed:
        return None

    valid = validate_tool_arguments(tool, arguments)
    if audit is not None:
        audit("ARGUMENT_VALIDATION", "ALLOW" if valid else "DENY", "VALID_ARGUMENTS" if valid else "INVALID_ARGUMENTS")
    if not valid:
        return None

    resource = resolve_authorized_resource(user, tool, arguments)
    if audit is not None:
        audit("RESOURCE_AUTHORIZATION", "ALLOW" if resource is not None else "DENY",
              "RESOURCE_ALLOWED" if resource is not None else "RESOURCE_DENIED")
    return resource


def _log_audit(entry: ToolAuditEntry) -> None:
    _AUDIT_LOGGER.info("%s %s %s %s %s", entry.user_id, entry.tool_name, entry.stage, entry.outcome, entry.reason)


def execute_tool_request(
    user_id: str,
    request: ToolCallRequest,
    approval_repository: ApprovalRepository,
    now: datetime,
    approval_id: str | None = None,
    *,
    audit_sink: Callable[[ToolAuditEntry], None] | None = None,
) -> ToolExecutionResult:
    """Run a simulated tool for an identity and clock supplied by the application."""
    blocked = ToolExecutionResult(BLOCKED, "Tool request could not be authorized.", None)
    error = ToolExecutionResult(ERROR, "Tool request could not be completed.", None)
    sink = _log_audit if audit_sink is None else audit_sink
    audit_user = audit_tool = "UNKNOWN"

    def audit(stage: str, outcome: str, reason: str) -> None:
        sink(ToolAuditEntry(audit_user, audit_tool, stage, outcome, reason))

    def finish(result: ToolExecutionResult, reason: str) -> ToolExecutionResult:
        audit("OUTCOME", result.status, reason)
        return result

    try:
        context = resolve_execution_context(user_id, request)
        if context is None:
            audit("CONTEXT_RESOLUTION", "DENY", "CONTEXT_UNAVAILABLE")
            return finish(blocked, "CONTEXT_UNAVAILABLE")
        user, tool = context
        if re.fullmatch(r"USER-[AB]-[0-9]{3}", user.user_id):
            audit_user = user.user_id
        if tool.name in _TOOL_HANDLERS:
            audit_tool = tool.name
        audit("CONTEXT_RESOLUTION", "ALLOW", "CONTEXT_RESOLVED")

        supplied_arguments = getattr(request, "arguments", None)
        # The schema permits one string identifier. Snapshot it for both
        # resource authorization and approval binding.
        arguments = dict(supplied_arguments) if isinstance(supplied_arguments, dict) else supplied_arguments
        resource = authorize_execution_request(user, tool, arguments, audit=audit)
        if resource is None:
            return finish(blocked, "AUTHORIZATION_DENIED")
        authorized_resource_id = resource.resource_id

        handler = get_tool_handler(tool.name)
        if not callable(handler):
            audit("HANDLER_RESOLUTION", "DENY", "HANDLER_UNAVAILABLE")
            return finish(error, "HANDLER_UNAVAILABLE")
        audit("HANDLER_RESOLUTION", "ALLOW", "HANDLER_RESOLVED")

        if tool.requires_approval:
            if approval_id is None:
                audit("APPROVAL", "DENY", "APPROVAL_MISSING")
                return finish(ToolExecutionResult(
                    APPROVAL_REQUIRED, "Approval is required for this tool.", None,
                ), "APPROVAL_MISSING")
            audit("APPROVAL", "START", "CHECK_AND_CONSUME")
            if not approval_repository.consume_approval(approval_id, user, tool, arguments, now):
                audit("APPROVAL", "DENY", "APPROVAL_REJECTED")
                return finish(blocked, "APPROVAL_REJECTED")
            audit("APPROVAL", "ALLOW", "APPROVAL_CONSUMED")
        else:
            audit("APPROVAL", "SKIP", "APPROVAL_NOT_REQUIRED")

        audit("EXECUTION", "START", "HANDLER_INVOCATION")
        try:
            result = handler(resource)
        except Exception:
            audit("EXECUTION", "ERROR", "HANDLER_FAILED")
            return finish(error, "HANDLER_FAILED")
        audit("EXECUTION", "COMPLETE", "HANDLER_RETURNED")
        try:
            checked = validate_tool_output(tool.name, authorized_resource_id, result)
        except Exception:
            audit("OUTPUT_VALIDATION", "ERROR", "OUTPUT_CHECK_FAILED")
            return finish(error, "OUTPUT_CHECK_FAILED")
        if checked is None:
            audit("OUTPUT_VALIDATION", "DENY", "OUTPUT_REJECTED")
            return finish(error, "OUTPUT_REJECTED")
        audit("OUTPUT_VALIDATION", "ALLOW", "OUTPUT_VALIDATED")
        return finish(checked, "REQUEST_COMPLETED")
    except Exception:
        return error
