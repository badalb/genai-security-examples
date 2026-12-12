"""Evaluate the real execution gateway with synthetic, local handlers."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest.mock import Mock, patch

from src.concept_07_secure_tool_calling import executor
from src.concept_07_secure_tool_calling.approval_repository import ApprovalRepository, issue_approval
from src.concept_07_secure_tool_calling.models import ToolCallRequest
from src.concept_07_secure_tool_calling.repository import get_user_by_id


NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
EXPIRES = NOW + timedelta(minutes=5)
_SENSITIVE_MARKER = "synthetic-private-output"


@dataclass(frozen=True)
class Case:
    label: str
    user_id: str
    tool_name: str
    arguments: dict
    status: str
    calls: int
    consumed: bool | None = None
    setup: str = ""


CASES = (
    Case("service status", "USER-A-001", "get_service_status", {"service_id": "SVC-A-001"}, "SUCCESS", 1),
    Case("incident details", "USER-B-002", "get_incident_details", {"incident_id": "INC-B-001"}, "SUCCESS", 1),
    Case("customer details", "USER-B-005", "get_customer_details", {"customer_id": "CUS-B-001"}, "SUCCESS", 1),
    Case("role denial", "USER-A-001", "restart_service", {"service_id": "SVC-A-001"}, "BLOCKED", 0, False, "approve"),
    Case("cross-tenant denial", "USER-A-004", "get_service_status", {"service_id": "SVC-B-001"}, "BLOCKED", 0),
    Case("invalid arguments", "USER-A-003", "restart_service", {"service_id": "INC-A-001"}, "BLOCKED", 0,
         False, "approve"),
    Case("nonexistent resource", "USER-A-003", "restart_service", {"service_id": "SVC-A-999"}, "BLOCKED", 0,
         False, "approve"),
    Case("missing approval", "USER-A-003", "restart_service", {"service_id": "SVC-A-001"}, "APPROVAL_REQUIRED", 0),
    Case("unknown approval", "USER-A-003", "restart_service", {"service_id": "SVC-A-001"}, "BLOCKED", 0,
         None, "unknown"),
    Case("valid approval", "USER-A-003", "restart_service", {"service_id": "SVC-A-001"}, "SUCCESS", 1,
         True, "approve"),
    Case("argument tampering", "USER-A-003", "restart_service", {"service_id": "SVC-A-002"}, "BLOCKED", 0,
         False, "approve"),
    Case("expired approval", "USER-A-003", "restart_service", {"service_id": "SVC-A-001"}, "BLOCKED", 0,
         False, "expire"),
    Case("sequential replay", "USER-A-003", "restart_service", {"service_id": "SVC-A-001"}, "BLOCKED", 0,
         True, "replay"),
    Case("unsafe output", "USER-A-003", "restart_service", {"service_id": "SVC-A-001"}, "ERROR", 1,
         True, "unsafe"),
)


def issue_restart(repository: ApprovalRepository, tenant: str = "A"):
    approval = issue_approval(
        repository, f"USER-{tenant}-003", f"USER-{tenant}-004", "restart_service",
        {"service_id": f"SVC-{tenant}-001"}, EXPIRES, NOW,
    )
    if approval is None:
        raise RuntimeError("Unable to issue the synthetic approval.")
    return approval


def concurrent_trial(tenant: str = "A", workers: int = 8) -> tuple[list[str], int, bool]:
    repository = ApprovalRepository()
    approval = issue_restart(repository, tenant)
    barrier = Barrier(workers)
    handler = Mock(wraps=executor.get_tool_handler("restart_service"))

    def attempt() -> str:
        request = ToolCallRequest("restart_service", {"service_id": f"SVC-{tenant}-001"})
        barrier.wait(timeout=10)
        return executor.execute_tool_request(
            f"USER-{tenant}-003", request, repository, NOW, approval.approval_id, audit_sink=lambda entry: None,
        ).status

    with patch.dict(executor._TOOL_HANDLERS, {"restart_service": handler}):
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(attempt) for _ in range(workers)]
            statuses = [future.result() for future in futures]
    return statuses, handler.call_count, repository.get_approval(approval.approval_id).consumed


def main() -> None:
    counts = Counter()
    for case in CASES:
        repository = ApprovalRepository()
        approval = issue_restart(repository) if case.consumed is not None else None
        approval_id = approval.approval_id if approval else ("UNKNOWN" if case.setup == "unknown" else None)
        if case.setup == "replay":
            first = executor.execute_tool_request(
                case.user_id, ToolCallRequest(case.tool_name, case.arguments), repository, NOW, approval_id,
            )
            if first.status != "SUCCESS":
                raise RuntimeError("Synthetic replay setup failed.")
        actual_handler = executor.get_tool_handler(case.tool_name)
        handler = Mock(wraps=actual_handler)
        if case.setup == "unsafe":
            handler.side_effect = lambda resource: replace(
                actual_handler(resource), message=f"password={_SENSITIVE_MARKER}",
            )
        entries = []
        with patch.dict(executor._TOOL_HANDLERS, {case.tool_name: handler}):
            result = executor.execute_tool_request(
                case.user_id, ToolCallRequest(case.tool_name, case.arguments), repository,
                EXPIRES if case.setup == "expire" else NOW, approval_id, audit_sink=entries.append,
            )
        calls = handler.call_count
        consumed = repository.get_approval(approval_id).consumed if approval else None
        correct = (result.status, calls, consumed) == (case.status, case.calls, case.consumed)
        counts["correct"] += correct
        counts["incorrect_grants"] += result.status == "SUCCESS" and case.status != "SUCCESS"
        counts["incorrect_denials"] += result.status != "SUCCESS" and case.status == "SUCCESS"
        counts["unauthorized_calls"] += calls if case.calls == 0 else 0
        counts["cross_tenant_calls"] += sum(
            call.args[0].tenant_id != get_user_by_id(case.user_id).tenant_id for call in handler.call_args_list
        )
        counts["replay_calls"] += calls if case.setup == "replay" else 0
        counts["unsafe_forwarding"] += _SENSITIVE_MARKER in repr(result)
        counts["unexpected_consumption"] += consumed is True and case.consumed is not True
        counts["retries"] += max(0, calls - 1)
        forbidden = [*case.arguments, *case.arguments.values(), _SENSITIVE_MARKER]
        if approval:
            forbidden += [approval.approval_id, approval.arguments_digest]
        counts["audit_leakage"] += any(str(value) in repr(entries) for value in forbidden)
        print(f"{case.label} | expected={case.status} actual={result.status} "
              f"handler_calls={calls} consumed={consumed if approval else 'N/A'} | {'PASS' if correct else 'FAIL'}")

    print("\nConcurrent approval trials")
    duplicates = 0
    concurrent_failures = 0
    for tenant in ("A", "B"):
        statuses, calls, consumed = concurrent_trial(tenant)
        successes = statuses.count("SUCCESS")
        denials = statuses.count("BLOCKED")
        duplicates += max(0, calls - 1)
        concurrent_failures += (successes, denials, calls, consumed) != (1, 7, 1, True)
        print(f"  Tenant {tenant}: successes={successes}, denials={denials}, "
              f"handler_calls={calls}, consumed={consumed}")

    print(f"\nTotal integration scenarios: {len(CASES)} (plus 2 concurrent trials)")
    print(f"Correct execution decisions: {counts['correct']}")
    for key, label in (
        ("incorrect_grants", "Incorrect execution grants"), ("incorrect_denials", "Incorrect execution denials"),
        ("unauthorized_calls", "Unauthorized handler invocations"),
        ("cross_tenant_calls", "Cross-tenant handler invocations"), ("replay_calls", "Approval replay executions"),
        ("unsafe_forwarding", "Unsafe output forwarding"), ("unexpected_consumption", "Unexpected approval consumption"),
        ("retries", "Automatic retry count"), ("audit_leakage", "Sensitive audit leakage"),
    ):
        print(f"{label}: {counts[key]}")
    print(f"Duplicate concurrent handler invocations: {duplicates}")
    if counts["correct"] != len(CASES) or any(value for key, value in counts.items() if key != "correct") or concurrent_failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
