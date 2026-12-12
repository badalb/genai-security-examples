"""Approval metadata and argument digests for tool calls."""

import hashlib
import hmac
import json
import re
from datetime import datetime, timezone

from .argument_validator import validate_tool_arguments
from .authorization import validate_user_context
from .models import TENANT_A, TENANT_B, ApprovalRecord, ToolDefinition, UserContext


def _validate_json_value(value: object) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings.")
            _validate_json_value(item)
    elif isinstance(value, list):
        for item in value:
            _validate_json_value(item)
    elif value is not None and not isinstance(value, (str, bool, int, float)):
        raise TypeError("Arguments must contain only JSON values.")


def generate_arguments_digest(arguments: dict) -> str:
    """Hash a JSON object as sorted, compact UTF-8 JSON using SHA-256."""
    if not isinstance(arguments, dict):
        raise TypeError("Arguments must be a dictionary.")

    _validate_json_value(arguments)
    encoded = json.dumps(
        arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def validate_approval_metadata(approval: ApprovalRecord) -> bool:
    """Check the structure of an approval record."""
    if not isinstance(approval, ApprovalRecord):
        return False

    for field in ("approval_id", "user_id", "tool_name", "approved_by"):
        value = getattr(approval, field, None)
        if not isinstance(value, str) or not value.strip():
            return False

    tenant = getattr(approval, "tenant_id", None)
    digest = getattr(approval, "arguments_digest", None)
    expires_at = getattr(approval, "expires_at", None)
    if (
        not isinstance(tenant, str)
        or tenant not in (TENANT_A, TENANT_B)
        or not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or not isinstance(expires_at, datetime)
        or type(getattr(approval, "consumed", None)) is not bool
    ):
        return False

    try:
        return expires_at.utcoffset() is not None
    except Exception:
        return False


def is_approval_valid(
    approval: ApprovalRecord,
    user: UserContext,
    tool: ToolDefinition,
    arguments: dict,
    now: datetime
) -> bool:
    """Check whether an unconsumed approval matches this request and time."""
    if (
        not validate_approval_metadata(approval)
        or not validate_user_context(user)
        or not validate_tool_arguments(tool, arguments)
        or not isinstance(now, datetime)
    ):
        return False

    try:
        if now.utcoffset() is None or approval.consumed:
            return False
        # Compare instants even during an ambiguous local hour.
        if now.astimezone(timezone.utc) >= approval.expires_at.astimezone(timezone.utc):
            return False
        if (
            approval.user_id != user.user_id
            or approval.tenant_id != user.tenant_id
            or approval.tool_name != tool.name
        ):
            return False
        return hmac.compare_digest(generate_arguments_digest(arguments), approval.arguments_digest)
    except Exception:
        return False
