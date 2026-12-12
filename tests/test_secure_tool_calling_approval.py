import hashlib
from dataclasses import replace
from datetime import datetime, timedelta, timezone, tzinfo
from unittest.mock import patch

import pytest

from src.concept_07_secure_tool_calling.approval import (
    generate_arguments_digest, is_approval_valid, validate_approval_metadata,
)
from src.concept_07_secure_tool_calling.models import TENANT_A, TENANT_B, ApprovalRecord
from src.concept_07_secure_tool_calling.repository import get_user_by_id
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


def test_digest_uses_sorted_compact_utf8_json():
    arguments = {"z": [1, True, None], "a": {"y": "café", "b": 2}}
    expected = hashlib.sha256('{"a":{"b":2,"y":"café"},"z":[1,true,null]}'.encode("utf-8")).hexdigest()
    assert generate_arguments_digest(arguments) == expected
    assert generate_arguments_digest({"a": {"b": 2, "y": "café"}, "z": [1, True, None]}) == expected


def test_digest_changes_when_the_resource_or_list_order_changes():
    original = generate_arguments_digest({"service_id": "SVC-A-001", "steps": [1, 2]})
    assert generate_arguments_digest({"service_id": "SVC-B-001", "steps": [1, 2]}) != original
    assert generate_arguments_digest({"service_id": "SVC-A-001", "steps": [2, 1]}) != original


@pytest.mark.parametrize("arguments", [
    None, [], "{}", {"nested": [{1: "value"}]}, {"value": (1, 2)}, {"value": {1}}, {"value": b"raw"},
])
def test_unsupported_arguments_raise_type_error(arguments):
    with pytest.raises(TypeError):
        generate_arguments_digest(arguments)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf")])
def test_nonfinite_numbers_are_rejected(value):
    with pytest.raises(ValueError):
        generate_arguments_digest({"value": value})


@pytest.fixture
def approval():
    return ApprovalRecord(
        "APP-001", "USER-A-003", TENANT_A, "restart_service", "a" * 64,
        "USER-A-004", datetime(2030, 1, 1, tzinfo=timezone.utc), False,
    )


@pytest.mark.parametrize("consumed", [False, True])
def test_valid_approval_metadata(approval, consumed):
    assert validate_approval_metadata(replace(approval, consumed=consumed)) is True
    assert validate_approval_metadata(replace(
        approval, tenant_id=TENANT_B,
        expires_at=datetime(2020, 1, 1, tzinfo=timezone(timedelta(hours=5))),
    )) is True


@pytest.mark.parametrize("field", [
    "approval_id", "user_id", "tenant_id", "tool_name", "arguments_digest",
    "approved_by", "expires_at", "consumed",
])
def test_missing_approval_fields_are_rejected(approval, field):
    delattr(approval, field)
    assert validate_approval_metadata(approval) is False


@pytest.mark.parametrize(("field", "value"), [
    ("approval_id", ""), ("user_id", " \t"), ("tool_name", None), ("approved_by", 7),
    ("tenant_id", "UNKNOWN"), ("tenant_id", []),
    ("arguments_digest", "a" * 63), ("arguments_digest", "a" * 65),
    ("arguments_digest", "A" * 64), ("arguments_digest", "g" * 64),
    ("arguments_digest", "a" * 64 + "\n"), ("arguments_digest", b"a" * 64),
    ("expires_at", "2030-01-01"), ("expires_at", datetime(2030, 1, 1)),
    ("consumed", 0), ("consumed", 1), ("consumed", "False"),
])
def test_malformed_approval_fields_are_rejected(approval, field, value):
    assert validate_approval_metadata(replace(approval, **{field: value})) is False


def test_non_record_is_rejected():
    assert validate_approval_metadata(None) is False
    assert validate_approval_metadata({}) is False


@pytest.mark.parametrize("offset", [None, "invalid"])
def test_timezone_must_provide_a_valid_offset(approval, offset):
    class FixtureTimezone(tzinfo):
        def utcoffset(self, dt):
            return offset

    expiration = datetime(2030, 1, 1, tzinfo=FixtureTimezone())
    assert validate_approval_metadata(replace(approval, expires_at=expiration)) is False


@pytest.fixture
def approved_request(approval):
    arguments = {"service_id": "SVC-A-001"}
    return (
        replace(approval, arguments_digest=generate_arguments_digest(arguments)),
        get_user_by_id("USER-A-003"), get_tool_definition("restart_service"), arguments,
    )


@pytest.mark.parametrize(("seconds", "expected"), [(-1, True), (0, False), (1, False)])
def test_approval_expiry_boundary_across_timezones(approved_request, seconds, expected):
    approval = approved_request[0]
    now = (approval.expires_at + timedelta(seconds=seconds)).astimezone(timezone(timedelta(hours=-5)))
    assert is_approval_valid(*approved_request, now) is expected
    assert approval.consumed is False


@pytest.mark.parametrize("now", [None, "2030-01-01", datetime(2029, 1, 1)])
def test_now_must_be_timezone_aware_datetime(approved_request, now):
    assert is_approval_valid(*approved_request, now) is False


@pytest.mark.parametrize("changes", [
    {"consumed": True}, {"approved_by": ""}, {"user_id": "USER-A-004"},
    {"tenant_id": TENANT_B}, {"tool_name": "get_service_status"},
])
def test_invalid_or_mismatched_approval_is_denied(approved_request, changes):
    approval, user, tool, arguments = approved_request
    assert is_approval_valid(
        replace(approval, **changes), user, tool, arguments, approval.expires_at - timedelta(seconds=1),
    ) is False


def test_invalid_identity_and_changed_or_invalid_arguments_are_denied(approved_request):
    approval, user, tool, arguments = approved_request
    now = approval.expires_at - timedelta(seconds=1)
    assert is_approval_valid(approval, None, tool, arguments, now) is False
    assert is_approval_valid(approval, user, tool, {}, now) is False
    assert is_approval_valid(approval, user, tool, {"service_id": "SVC-A-002"}, now) is False


def test_digest_generation_failure_is_denied(approved_request):
    now = approved_request[0].expires_at - timedelta(seconds=1)
    with patch("src.concept_07_secure_tool_calling.approval.generate_arguments_digest", side_effect=ValueError):
        assert is_approval_valid(*approved_request, now) is False


def test_datetime_conversion_failure_is_denied(approved_request):
    class InvalidConversion(datetime):
        def astimezone(self, tz):
            raise OverflowError("synthetic conversion failure")

    assert is_approval_valid(*approved_request, InvalidConversion(2029, 1, 1, tzinfo=timezone.utc)) is False
