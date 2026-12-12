"""Trusted, process-local issuance and consumption of tool approvals."""

from copy import deepcopy
from datetime import datetime, timezone
from threading import Lock
from uuid import uuid4

from .approval import generate_arguments_digest, is_approval_valid, validate_approval_metadata
from .argument_validator import validate_tool_arguments
from .authorization import is_tool_authorized, validate_user_context
from .models import ADMIN, ApprovalRecord, ToolDefinition, UserContext
from .repository import get_user_by_id
from .resource_authorization import resolve_authorized_resource
from .tool_registry import get_tool_definition


class ApprovalRepository:
    """Keep approval state private to the trusted application process."""

    def __init__(self) -> None:
        self._records: dict[str, ApprovalRecord] = {}
        self._lock = Lock()

    def _store_issued_approval(self, approval: ApprovalRecord) -> bool:
        record = deepcopy(approval)
        if not validate_approval_metadata(record) or record.consumed:
            return False

        with self._lock:
            if record.approval_id in self._records:
                return False
            self._records[record.approval_id] = record
            return True

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        if not isinstance(approval_id, str):
            return None
        with self._lock:
            return deepcopy(self._records.get(approval_id))

    def consume_approval(
        self,
        approval_id: str,
        user: UserContext,
        tool: ToolDefinition,
        arguments: dict,
        now: datetime,
    ) -> bool:
        """Grant one execution attempt. This does not guarantee tool execution."""
        if not isinstance(approval_id, str):
            return False

        with self._lock:
            approval = self._records.get(approval_id)
            if approval is None or not is_approval_valid(approval, user, tool, arguments, now):
                return False
            approval.consumed = True
            return True


def issue_approval(
    repository: ApprovalRepository,
    requester_id: str,
    approver_id: str,
    tool_name: str,
    arguments: dict,
    expires_at: datetime,
    now: datetime,
) -> ApprovalRecord | None:
    """Issue an approval from a simulated trusted application identity boundary.

    IDs and the clock are supplied by trusted application code. Repository
    lookups resolve identity attributes but do not authenticate the actors.
    Model output is not evidence that an approver authorized the request.
    """
    if (
        not all(isinstance(value, str) and value.strip() for value in (requester_id, approver_id, tool_name))
        or requester_id == approver_id
        or not isinstance(expires_at, datetime)
        or not isinstance(now, datetime)
    ):
        return None

    try:
        if (
            now.utcoffset() is None
            or expires_at.utcoffset() is None
            or expires_at.astimezone(timezone.utc) <= now.astimezone(timezone.utc)
        ):
            return None

        requester = get_user_by_id(requester_id)
        approver = get_user_by_id(approver_id)
        if (
            not validate_user_context(requester)
            or not validate_user_context(approver)
            or requester.user_id != requester_id
            or approver.user_id != approver_id
            or ADMIN not in approver.roles
            or requester.tenant_id != approver.tenant_id
        ):
            return None

        tool = get_tool_definition(tool_name)
        if not is_tool_authorized(requester, tool) or tool.name != tool_name or not tool.requires_approval:
            return None

        approved_arguments = deepcopy(arguments)
        if (
            not validate_tool_arguments(tool, approved_arguments)
            or resolve_authorized_resource(requester, tool, approved_arguments) is None
        ):
            return None

        approval = ApprovalRecord(
            approval_id=str(uuid4()),
            user_id=requester.user_id,
            tenant_id=requester.tenant_id,
            tool_name=tool.name,
            arguments_digest=generate_arguments_digest(approved_arguments),
            approved_by=approver.user_id,
            expires_at=expires_at,
            consumed=False,
        )
        if repository._store_issued_approval(approval):
            return approval
    except Exception:
        return None
    return None
