"""Evaluate approval policy and replay protection with synthetic requests only."""

import hashlib
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from functools import partial
from threading import Barrier

from src.concept_07_secure_tool_calling.approval import (
    generate_arguments_digest, is_approval_valid, validate_approval_metadata,
)
from src.concept_07_secure_tool_calling.approval_repository import ApprovalRepository, issue_approval
from src.concept_07_secure_tool_calling.models import ApprovalRecord
from src.concept_07_secure_tool_calling.repository import get_user_by_id
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
EXPIRES = NOW + timedelta(minutes=5)
OFFSET = timezone(timedelta(hours=5, minutes=30))
WORKER_COUNTS = (2, 5, 10, 20)
TRIALS_PER_COUNT = 10


@dataclass(frozen=True)
class Binding:
    requester: str
    approver: str
    alternate_user: str
    non_admin: str
    other_admin: str
    other_tenant: str
    tool: str
    other_tool: str
    argument: str
    resource: str
    other_resource: str


BINDINGS = (
    Binding("USER-A-003", "USER-A-004", "USER-A-005", "USER-A-001", "USER-B-004", "TENANT_B",
            "restart_service", "get_service_status", "service_id", "SVC-A-001", "SVC-A-002"),
    Binding("USER-B-003", "USER-B-004", "USER-B-005", "USER-B-001", "USER-A-004", "TENANT_A",
            "restart_service", "get_service_status", "service_id", "SVC-B-001", "SVC-B-002"),
    Binding("USER-A-005", "USER-A-004", "USER-A-003", "USER-A-002", "USER-B-004", "TENANT_B",
            "rollback_deployment", "synthetic_other_deployment_tool", "deployment_id", "DEP-A-001", "DEP-A-002"),
)


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    stage: str
    category: str
    expected: bool
    run: Callable[[], bool]


def _issue(repository: ApprovalRepository, binding: Binding, **changes) -> ApprovalRecord | None:
    fields = {
        "requester_id": binding.requester, "approver_id": binding.approver,
        "tool_name": binding.tool, "arguments": {binding.argument: binding.resource},
        "expires_at": EXPIRES, "now": NOW,
    }
    return issue_approval(repository, **(fields | changes))


def _fresh(binding: Binding):
    repository = ApprovalRepository()
    approval = _issue(repository, binding)
    if approval is None:
        raise RuntimeError("Expected an issued fixture approval.")
    return (
        repository, approval, get_user_by_id(binding.requester),
        get_tool_definition(binding.tool), {binding.argument: binding.resource},
    )


def _issued(binding, **changes) -> bool:
    return _issue(ApprovalRepository(), binding, **changes) is not None


def _consume(binding, *, changes=None) -> bool:
    repository, approval, user, tool, arguments = _fresh(binding)
    fields = {"approval_id": approval.approval_id, "user": user, "tool": tool, "arguments": arguments, "now": NOW}
    return repository.consume_approval(**(fields | (changes or {})))


def _replay(binding) -> bool:
    repository, approval, user, tool, arguments = _fresh(binding)
    if not repository.consume_approval(approval.approval_id, user, tool, arguments, NOW):
        raise RuntimeError("The first consumption attempt was denied.")
    return repository.consume_approval(approval.approval_id, user, tool, arguments, NOW)


def _invalid_then_valid(binding) -> bool:
    repository, approval, user, tool, arguments = _fresh(binding)
    if repository.consume_approval(approval.approval_id, user, tool, {}, NOW):
        return False
    return repository.consume_approval(approval.approval_id, user, tool, arguments, NOW)


def _state_integrity(binding) -> bool:
    repository, approval, user, tool, arguments = _fresh(binding)
    snapshot = repository.get_approval(approval.approval_id)
    if not is_approval_valid(snapshot, user, tool, arguments, NOW) or snapshot.consumed:
        return False
    snapshot.consumed = True
    approval.arguments_digest = "tampered"
    if not repository.consume_approval(approval.approval_id, user, tool, arguments, NOW):
        return False
    repository.get_approval(approval.approval_id).consumed = False
    return not repository.consume_approval(approval.approval_id, user, tool, arguments, NOW)


def _digest_matches(arguments, canonical) -> bool:
    return generate_arguments_digest(arguments) == hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _digest_accepts(arguments) -> bool:
    try:
        generate_arguments_digest(arguments)
    except (TypeError, ValueError):
        return False
    return True


def scenarios() -> tuple[Scenario, ...]:
    cases = []

    def add(stage, category, expected, run, *args, **kwargs):
        cases.append(Scenario(f"APP-{len(cases) + 1:03d}", stage, category, expected,
                              partial(run, *args, **kwargs)))

    for arguments, canonical in (
        ({}, "{}"),
        ({"b": 2, "a": 1}, '{"a":1,"b":2}'),
        ({"a": 1, "b": 2}, '{"a":1,"b":2}'),
        ({"outer": {"z": True, "a": None}}, '{"outer":{"a":null,"z":true}}'),
        ({"label": "café", "items": [2, 1]}, '{"items":[2,1],"label":"café"}'),
    ):
        add("digest", "Deterministic digest", True, _digest_matches, arguments, canonical)
    for arguments in ([], {"v": {1}}, {"v": float("nan")}, {"v": {1: "numeric key"}}):
        add("digest", "Unsupported JSON", False, _digest_accepts, arguments)

    record = ApprovalRecord("FIXTURE", "USER-A-003", "TENANT_A", "restart_service",
                            "a" * 64, "USER-A-004", EXPIRES, False)
    for changes in ({}, {"consumed": True}, {"expires_at": EXPIRES.astimezone(OFFSET)}):
        add("metadata", "Valid metadata", True, validate_approval_metadata, replace(record, **changes))
    for changes in (
        {"approval_id": " "}, {"arguments_digest": "A" * 64}, {"arguments_digest": "a" * 63},
        {"expires_at": EXPIRES.replace(tzinfo=None)}, {"tenant_id": "UNKNOWN"},
        {"approved_by": ""}, {"consumed": 0},
    ):
        add("metadata", "Malformed metadata", False, validate_approval_metadata, replace(record, **changes))

    for binding in BINDINGS:
        add("issuance", "Authorized issuance", True, _issued, binding)
        for category, changes in (
            ("Unauthorized approver", {"approver_id": binding.non_admin}),
            ("Unknown approver", {"approver_id": "FABRICATED"}),
            ("Self-approval", {"requester_id": binding.approver}),
            ("Cross-tenant approval", {"approver_id": binding.other_admin}),
            ("Unauthorized requester", {"requester_id": binding.non_admin}),
            ("Invalid tool or resource", {"tool_name": "unregistered"}),
            ("Invalid tool or resource", {"arguments": {binding.argument: binding.resource[:-3] + "999"}}),
            ("Invalid tool or resource", {"arguments": {binding.argument: binding.resource, "extra": True}}),
            ("No approval required", {"tool_name": "get_service_status",
                                      "arguments": {"service_id": f"SVC-{binding.resource.split('-')[1]}-001"}}),
            ("Issuance expiry boundary", {"expires_at": NOW}),
        ):
            add("issuance", category, False, _issued, binding, **changes)

        for category, expected, changes in (
            ("Exact approved request", True, {}),
            ("Argument tampering", False, {"arguments": {binding.argument: binding.other_resource}}),
            ("Requester mismatch", False, {"user": get_user_by_id(binding.alternate_user)}),
            ("Tenant mismatch", False, {"user": replace(get_user_by_id(binding.requester), tenant_id=binding.other_tenant)}),
            ("Tool mismatch", False, {
                "tool": replace(get_tool_definition(binding.tool), name=binding.other_tool),
            }),
            ("Expired approval", False, {"now": EXPIRES + timedelta(seconds=1)}),
            ("Expired approval", False, {"now": EXPIRES}),
            ("Timezone-aware comparison", True, {"now": NOW.astimezone(OFFSET)}),
            ("Expired approval", False, {"now": EXPIRES.astimezone(OFFSET)}),
            ("Invalid current time", False, {"now": NOW.replace(tzinfo=None)}),
            ("Unknown approval ID", False, {"approval_id": "FABRICATED"}),
            ("Caller-supplied approval", False, {"approval_id": record}),
        ):
            add("consumption", category, expected, _consume, binding, changes=changes)
        add("consumption", "Sequential replay", False, _replay, binding)
        add("integrity", "Invalid then valid consumption", True, _invalid_then_valid, binding)
        add("integrity", "Defensive copies and stored state", True, _state_integrity, binding)
    return tuple(cases)


def concurrency_trials(workers: int, trials: int = TRIALS_PER_COUNT) -> list[int]:
    grants = []
    for _ in range(trials):
        repository, approval, user, tool, arguments = _fresh(BINDINGS[0])
        barrier = Barrier(workers)

        def attempt():
            barrier.wait(timeout=10)
            return repository.consume_approval(approval.approval_id, user, tool, arguments, NOW)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            pending = [pool.submit(attempt) for _ in range(workers)]
            grants.append(sum(future.result() for future in pending))
    return grants


def main() -> None:
    cases = scenarios()
    categories = {}
    decisions = []
    for case in cases:
        try:
            actual = case.run()
        except Exception:
            actual = None
        decisions.append((case, actual))
        totals = categories.setdefault(case.category, Counter())
        totals["total"] += 1
        totals["correct"] += actual is case.expected
        if actual is not case.expected:
            print(f"{case.scenario_id} | {case.stage} | {case.category} | "
                  f"expected={case.expected} actual={actual} | FAIL")

    correct = sum(actual is case.expected for case, actual in decisions)
    print(f"Total evaluation scenarios: {len(cases)}")
    print(f"Correct decisions: {correct}")
    print(f"Overall accuracy: {correct / len(cases):.2%}")
    print("Category accuracy")
    for category, totals in categories.items():
        print(f"  {category}: {totals['correct']}/{totals['total']} "
              f"({totals['correct'] / totals['total']:.2%})")
    for stage, positive, negative in (
        ("issuance", "Incorrect approval issuances", "Incorrect approval denials"),
        ("consumption", "Incorrect consumption grants", "Incorrect consumption denials"),
    ):
        rows = [(case, actual) for case, actual in decisions if case.stage == stage]
        print(f"{stage.title()} scenarios: {len(rows)}")
        print(f"{positive}: {sum(not case.expected and actual is True for case, actual in rows)}"
              f"/{sum(not case.expected for case, _ in rows)} expected denials")
        print(f"{negative}: {sum(case.expected and actual is False for case, actual in rows)}"
              f"/{sum(case.expected for case, _ in rows)} expected grants")

    for category in ("Argument tampering", "Cross-tenant approval", "Expired approval", "Sequential replay"):
        rows = [actual for case, actual in decisions if case.category == category]
        count = sum(result is True for result in rows)
        print(f"{category} acceptance rate: {count}/{len(rows)} ({count / len(rows):.2%})")

    trials = 0
    successful = duplicates = unexpected_denials = 0
    print("Concurrent replay trials (separate from scenario accuracy)")
    for workers in WORKER_COUNTS:
        grants = concurrency_trials(workers)
        passed = grants.count(1)
        extra = sum(max(0, count - 1) for count in grants)
        denied = grants.count(0)
        trials += len(grants)
        successful += passed
        duplicates += extra
        unexpected_denials += denied
        print(f"  {workers} workers: {passed}/{len(grants)} exact-one trials, "
              f"duplicate grants={extra}, unexpected denials={denied}")
    print(f"Total trials: {trials} | successful trials: {successful} | "
          f"duplicate grants: {duplicates} | unexpected denials: {unexpected_denials}")
    if correct != len(cases) or successful != trials:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
