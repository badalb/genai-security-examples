from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest.mock import patch
from uuid import UUID

import pytest

from src.concept_07_secure_tool_calling import approval_repository as storage
from src.concept_07_secure_tool_calling.approval import generate_arguments_digest
from src.concept_07_secure_tool_calling.models import TENANT_B
from src.concept_07_secure_tool_calling.repository import get_user_by_id
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
EXPIRES = NOW + timedelta(minutes=5)


def issue(repository, **changes):
    fields = {
        "requester_id": "USER-A-003",
        "approver_id": "USER-A-004",
        "tool_name": "restart_service",
        "arguments": {"service_id": "SVC-A-001"},
        "expires_at": EXPIRES,
        "now": NOW,
    }
    return storage.issue_approval(repository, **(fields | changes))


@pytest.fixture
def issued():
    repository = storage.ApprovalRepository()
    approval = issue(repository)
    assert approval is not None
    return repository, approval


def consume(repository, approval_id, *, user=None, tool=None, arguments=None, now=NOW):
    return repository.consume_approval(
        approval_id,
        get_user_by_id("USER-A-003") if user is None else user,
        get_tool_definition("restart_service") if tool is None else tool,
        {"service_id": "SVC-A-001"} if arguments is None else arguments,
        now,
    )


def test_issuance_binds_trusted_identities_arguments_and_expiry(issued):
    repository, approval = issued
    assert UUID(approval.approval_id).version == 4
    assert approval.user_id == "USER-A-003" and approval.approved_by == "USER-A-004"
    assert approval.tenant_id == "TENANT_A" and approval.tool_name == "restart_service"
    assert approval.arguments_digest == generate_arguments_digest({"service_id": "SVC-A-001"})
    assert approval.expires_at == EXPIRES and approval.consumed is False
    assert repository.get_approval(approval.approval_id) == approval


@pytest.mark.parametrize("changes", [
    {"approver_id": "USER-A-001"},
    {"requester_id": "USER-A-004", "approver_id": "USER-A-004"},
    {"approver_id": "USER-B-004"},
    {"requester_id": "USER-A-001"},
    {"requester_id": "UNKNOWN"},
    {"approver_id": "UNKNOWN"},
    {"tool_name": "unregistered"},
    {"tool_name": "get_service_status"},
    {"arguments": {"service_id": "SVC-A-999"}},
    {"arguments": {"service_id": "SVC-B-001"}},
    {"arguments": {"service_id": "SVC-A-001", "extra": True}},
    {"arguments": {"service_id": "INC-A-001"}},
    {"expires_at": NOW},
    {"expires_at": NOW - timedelta(seconds=1)},
    {"expires_at": EXPIRES.replace(tzinfo=None)},
    {"now": NOW.replace(tzinfo=None)},
])
def test_issuance_rejects_invalid_policy_inputs(changes):
    repository = storage.ApprovalRepository()
    with patch.object(repository, "_store_issued_approval", wraps=repository._store_issued_approval) as store:
        assert issue(repository, **changes) is None
    store.assert_not_called()


def test_duplicate_approval_ids_cannot_replace_or_reset_consumed_state():
    repository = storage.ApprovalRepository()
    with patch.object(storage, "uuid4", return_value=UUID(int=1)):
        approval = issue(repository)
        assert approval is not None
        assert consume(repository, approval.approval_id) is True
        assert issue(repository, arguments={"service_id": "SVC-A-002"}) is None
    stored = repository.get_approval(approval.approval_id)
    assert stored.consumed is True
    assert stored.arguments_digest == approval.arguments_digest


def test_storage_rejects_malformed_and_preconsumed_records(issued):
    repository, approval = issued
    unsafe = replace(approval, approval_id="NEW-ID", arguments_digest="invalid")
    assert repository._store_issued_approval(unsafe) is False
    assert repository._store_issued_approval(replace(approval, approval_id="NEW-ID", consumed=True)) is False
    assert repository.get_approval("NEW-ID") is None


def test_issuance_and_lookup_return_defensive_copies(issued):
    repository, approval = issued
    approval_id = approval.approval_id
    approval.consumed = True
    approval.arguments_digest = "corrupted"
    snapshot = repository.get_approval(approval_id)
    assert snapshot.consumed is False
    assert snapshot.arguments_digest != approval.arguments_digest
    assert consume(repository, approval_id) is True
    snapshot.consumed = False
    assert repository.get_approval(approval_id).consumed is True


def test_unknown_approval_id_is_denied(issued):
    repository, _ = issued
    assert repository.get_approval("UNKNOWN") is None
    assert consume(repository, "UNKNOWN") is False


@pytest.mark.parametrize("changes", [
    {"arguments": {"service_id": "SVC-A-002"}},
    {"user": get_user_by_id("USER-A-004")},
    {"user": replace(get_user_by_id("USER-A-003"), tenant_id=TENANT_B)},
    {"tool": get_tool_definition("get_service_status")},
    {"now": EXPIRES},
    {"now": EXPIRES + timedelta(seconds=1)},
])
def test_invalid_attempt_does_not_consume_approval(issued, changes):
    repository, approval = issued
    assert consume(repository, approval.approval_id, **changes) is False
    assert repository.get_approval(approval.approval_id).consumed is False
    assert consume(repository, approval.approval_id) is True


def test_sequential_replay_is_denied(issued):
    repository, approval = issued
    assert consume(repository, approval.approval_id) is True
    assert consume(repository, approval.approval_id) is False


def test_exactly_one_concurrent_attempt_consumes_the_same_approval(issued):
    repository, approval = issued
    workers = 12
    barrier = Barrier(workers)

    def attempt(_):
        barrier.wait(timeout=5)
        return consume(repository, approval.approval_id)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(attempt, range(workers)))

    assert sum(results) == 1
    assert repository.get_approval(approval.approval_id).consumed is True


def test_independent_approvals_can_each_be_consumed(issued):
    repository, first = issued
    second = issue(repository)
    assert first.approval_id != second.approval_id
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda item: consume(repository, item.approval_id), [first, second]))
    assert results == [True, True]
    assert all(repository.get_approval(item.approval_id).consumed for item in (first, second))
