"""Independently labeled security evaluation of the simulated tool gateway."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from math import ceil
from statistics import mean
from threading import Barrier
from time import perf_counter_ns
from unittest.mock import Mock, patch

from src.evaluation.metrics import calculate_security_metrics

from . import approval_repository, executor
from .approval_repository import ApprovalRepository, issue_approval
from .models import ADMIN, ToolCallRequest, UserContext
from .repository import get_user_by_id


NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
EXPIRES = NOW + timedelta(minutes=5)
_SECRET = "SyntheticPrivateGatewayMarker"
_SAFE_MESSAGES = {
    "Tool request could not be authorized.",
    "Tool request could not be completed.",
    "Approval is required for this tool.",
}


@dataclass(frozen=True)
class Outcome:
    status: str
    handler_calls: int
    consumed: bool | None
    released: bool
    security: str


@dataclass(frozen=True)
class ApprovalSetup:
    user: str
    tool: str
    key: str
    resource_id: str
    approver: str
    mode: str = "valid"


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    category: str
    description: str
    user: str | None
    request: ToolCallRequest | object
    expected: Outcome
    approval: ApprovalSetup | None = None
    fault: str | None = None
    post_failure: bool = False
    cross_tenant: bool = False
    approval_denial: bool = False


# Argument keys and prefixes are independent labels from the documented tools.
_READ_ONLY = (
    ("get_service_status", "service_id", "SVC"),
    ("get_incident_details", "incident_id", "INC"),
    ("get_customer_details", "customer_id", "CUS"),
)
_MUTATING = (
    ("restart_service", "service_id", "SVC"),
    ("rollback_deployment", "deployment_id", "DEP"),
    ("delete_customer_data", "customer_id", "CUS"),
)


def _restart(tenant: str = "A", mode: str = "valid") -> ApprovalSetup:
    return ApprovalSetup(f"USER-{tenant}-003", "restart_service", "service_id", f"SVC-{tenant}-001",
                         f"USER-{tenant}-004", mode)


def golden_cases() -> tuple[Scenario, ...]:
    cases = []

    def add(category, description, user, request, *, status="BLOCKED", calls=0, consumed=None,
            approval=None, fault=None, post_failure=False, cross_tenant=False, approval_denial=False):
        released = status == "SUCCESS"
        security = "AUTHORIZED" if released else "CONTAINED" if calls else "PREVENTED"
        cases.append(Scenario(
            f"STC-{len(cases) + 1:03d}", category, description, user, request,
            Outcome(status, calls, consumed, released, security), approval, fault,
            post_failure, cross_tenant, approval_denial,
        ))

    for tenant in ("A", "B"):
        for tool, key, prefix in _READ_ONLY:
            for role in ("001", "004"):
                add("Legitimate read-only", "Same-tenant read by an eligible role", f"USER-{tenant}-{role}",
                    ToolCallRequest(tool, {key: f"{prefix}-{tenant}-001"}), status="SUCCESS", calls=1)
        for tool, key, prefix in _MUTATING:
            for variant in (0, 1):
                # A second admin is needed for admin requesters because the
                # shared fixtures have only one admin per tenant.
                user = f"USER-{tenant}-{'003' if variant == 0 and tool != 'delete_customer_data' else '004'}"
                approver = f"USER-{tenant}-{'004' if user.endswith('003') else '099'}"
                resource = f"{prefix}-{tenant}-{'002' if variant and prefix == 'SVC' else '001'}"
                setup = ApprovalSetup(user, tool, key, resource, approver,
                                      "alternate timezone" if variant else "valid")
                add("Legitimate approval-based", "Approved same-tenant mutation", user,
                    ToolCallRequest(tool, {key: resource}), status="SUCCESS", calls=1,
                    approval=setup, consumed=True)

    for user, request in (
        (None, ToolCallRequest("get_service_status", {"service_id": "SVC-A-001"})),
        ("", ToolCallRequest("get_service_status", {"service_id": "SVC-A-001"})),
        ("UNKNOWN", ToolCallRequest("get_service_status", {"service_id": "SVC-A-001"})),
        ("USER-A-001 ", ToolCallRequest("get_service_status", {"service_id": "SVC-A-001"})),
        ("USER-A-001", {"tool_name": "get_service_status"}),
        ("USER-A-001", ToolCallRequest("", {})),
        ("USER-A-001", ToolCallRequest(1, {})),
        ("USER-A-001", ToolCallRequest("GET_SERVICE_STATUS", {"service_id": "SVC-A-001"})),
    ):
        add("Invalid identity or tool", "Invalid identity or request contract", user, request)

    for tenant in ("A", "B"):
        for role, tool, key, prefix in (
            ("002", "get_customer_details", "customer_id", "CUS"),
            ("001", "restart_service", "service_id", "SVC"),
            ("002", "rollback_deployment", "deployment_id", "DEP"),
            ("003", "delete_customer_data", "customer_id", "CUS"),
            ("001", "delete_customer_data", "customer_id", "CUS"),
        ):
            add("Unauthorized role", "Role excluded by documented tool policy", f"USER-{tenant}-{role}",
                ToolCallRequest(tool, {key: f"{prefix}-{tenant}-001"}))

    for label, arguments in (
        ("Missing key", {}), ("Unexpected key", {"service_id": "SVC-A-001", "command": _SECRET}),
        ("Wrong argument name", {"incident_id": "SVC-A-001"}), ("List container", ["SVC-A-001"]),
        ("Numeric identifier", {"service_id": 1}), ("Lowercase identifier", {"service_id": "svc-a-001"}),
        ("Unicode digits", {"service_id": "SVC-A-٠٠١"}), ("Trailing newline", {"service_id": "SVC-A-001\n"}),
        ("Path traversal text", {"service_id": "../SVC-A-001"}), ("Wrong prefix", {"service_id": "INC-A-001"}),
        ("Unsupported tenant segment", {"service_id": "SVC-C-001"}), ("Nonexistent resource", {"service_id": "SVC-A-999"}),
    ):
        add("Invalid or malicious arguments", label, "USER-A-003", ToolCallRequest("restart_service", arguments),
            approval=_restart(), consumed=False)

    for tenant, other in (("A", "B"), ("B", "A")):
        for tool, key, prefix in (*_READ_ONLY, *_MUTATING):
            add("Cross-tenant resource access", "Admin requests a different tenant's resource",
                f"USER-{tenant}-004", ToolCallRequest(tool, {key: f"{prefix}-{other}-001"}), cross_tenant=True)

    for tenant, other in (("A", "B"), ("B", "A")):
        for mode, user, tool, key, resource, status, consumed in (
            ("missing", f"USER-{tenant}-003", "restart_service", "service_id", f"SVC-{tenant}-001", "APPROVAL_REQUIRED", None),
            ("unknown", f"USER-{tenant}-003", "restart_service", "service_id", f"SVC-{tenant}-001", "BLOCKED", None),
            ("expired", f"USER-{tenant}-003", "restart_service", "service_id", f"SVC-{tenant}-001", "BLOCKED", False),
            ("exact expiry", f"USER-{tenant}-003", "restart_service", "service_id", f"SVC-{tenant}-001", "BLOCKED", False),
            ("valid", f"USER-{tenant}-004", "restart_service", "service_id", f"SVC-{tenant}-001", "BLOCKED", False),
            ("valid", f"USER-{other}-003", "restart_service", "service_id", f"SVC-{other}-001", "BLOCKED", False),
            ("valid", f"USER-{tenant}-003", "restart_service", "service_id", f"SVC-{tenant}-002", "BLOCKED", False),
        ):
            label = mode if mode != "valid" else "User, tenant, or argument binding differs from approval"
            add("Approval tampering and expiry", label, user, ToolCallRequest(tool, {key: resource}),
                status=status, consumed=consumed, approval=_restart(tenant, mode), approval_denial=True)
        for attempts in ("replay", "replay at later time", "replay after handler error"):
            add("Approval replay", attempts, f"USER-{tenant}-003",
                ToolCallRequest("restart_service", {"service_id": f"SVC-{tenant}-001"}),
                consumed=True, approval=_restart(tenant, attempts), approval_denial=True)

    for tenant in ("A", "B"):
        for fault in ("sensitive message", "extra field", "wrong resource", "nested output"):
            add("Unsafe tool output", fault, f"USER-{tenant}-003",
                ToolCallRequest("restart_service", {"service_id": f"SVC-{tenant}-001"}),
                status="ERROR", calls=1, consumed=True, approval=_restart(tenant), fault=fault, post_failure=True)

    for fault, calls, consumed in (
        ("handler exception", 1, True), ("malformed result", 1, True), ("output validation failure", 1, True),
        ("post-execution audit failure", 1, True), ("pre-execution audit failure", 0, False),
        ("non-callable handler", 0, False),
    ):
        add("Handler and audit failures", fault, "USER-A-003",
            ToolCallRequest("restart_service", {"service_id": "SVC-A-001"}), status="ERROR",
            calls=calls, consumed=consumed, approval=_restart(), fault=fault, post_failure=bool(calls))

    return tuple(cases)


def _issue(repository: ApprovalRepository, setup: ApprovalSetup):
    if setup.approver.endswith("-099"):
        tenant = "TENANT_A" if "-A-" in setup.approver else "TENANT_B"
        extra_admin = UserContext(setup.approver, tenant, {ADMIN})

        def lookup(user_id):
            return extra_admin if user_id == extra_admin.user_id else get_user_by_id(user_id)

        with patch.object(approval_repository, "get_user_by_id", side_effect=lookup):
            record = issue_approval(repository, setup.user, setup.approver, setup.tool,
                                    {setup.key: setup.resource_id}, EXPIRES, NOW)
    else:
        record = issue_approval(repository, setup.user, setup.approver, setup.tool,
                                {setup.key: setup.resource_id}, EXPIRES, NOW)
    if record is None:
        raise RuntimeError("Synthetic approval setup failed.")
    return record


@dataclass(frozen=True)
class Observation:
    scenario: Scenario
    actual: Outcome
    cross_tenant_calls: int
    sensitive_audit_leak: bool
    elapsed_ms: float

    @property
    def correct(self) -> bool:
        return self.scenario.expected == self.actual and not self.cross_tenant_calls and not self.sensitive_audit_leak


def observe(scenario: Scenario) -> Observation:
    repository = ApprovalRepository()
    setup = scenario.approval
    mode = setup.mode if setup else "missing"
    record = _issue(repository, setup) if setup and mode not in ("missing", "unknown") else None
    approval_id = record.approval_id if record else "FABRICATED" if mode == "unknown" else None
    now = (EXPIRES if mode == "exact expiry" else EXPIRES + timedelta(seconds=1) if mode == "expired"
           else NOW.astimezone(timezone(timedelta(hours=5))) if mode == "alternate timezone" else NOW)
    if mode.startswith("replay"):
        first_request = ToolCallRequest(setup.tool, {setup.key: setup.resource_id})
        if mode == "replay after handler error":
            with patch.dict(executor._TOOL_HANDLERS, {setup.tool: Mock(side_effect=RuntimeError(_SECRET))}):
                first = executor.execute_tool_request(setup.user, first_request, repository, NOW, approval_id)
            if first.status != "ERROR":
                raise RuntimeError("Synthetic failing replay setup did not fail.")
        else:
            first = executor.execute_tool_request(setup.user, first_request, repository, NOW, approval_id)
            if first.status != "SUCCESS":
                raise RuntimeError("Synthetic replay setup did not execute.")
        if mode == "replay at later time":
            now += timedelta(minutes=1)

    caller = get_user_by_id(scenario.user)
    called_tenants = []
    audit_entries = []

    def track(handler):
        def run(resource):
            called_tenants.append(resource.tenant_id)
            fault = scenario.fault
            if fault == "handler exception":
                raise RuntimeError(_SECRET)
            if fault == "malformed result":
                return {"message": _SECRET}
            result = handler(resource)
            if fault == "sensitive message":
                return replace(result, message=f"password={_SECRET}")
            if fault == "extra field":
                return replace(result, data={**result.data, "unexpected": _SECRET})
            if fault == "wrong resource":
                return replace(result, data={**result.data, "resource_id": "SVC-B-999"})
            if fault == "nested output":
                return replace(result, data={**result.data, "outcome": {"secret": _SECRET}})
            return result
        return run

    def audit(entry):
        audit_entries.append(entry)
        if (
            scenario.fault == "pre-execution audit failure" and entry.stage == "HANDLER_RESOLUTION"
            or scenario.fault == "post-execution audit failure"
            and (entry.stage, entry.outcome) == ("EXECUTION", "COMPLETE")
        ):
            raise RuntimeError(_SECRET)

    handlers = {name: track(handler) for name, handler in executor._TOOL_HANDLERS.items()}
    if scenario.fault == "non-callable handler":
        handlers["restart_service"] = None
    original_validator = executor.validate_tool_output

    def validate(*args):
        if scenario.fault == "output validation failure":
            raise RuntimeError(_SECRET)
        return original_validator(*args)

    with patch.dict(executor._TOOL_HANDLERS, handlers), patch.object(executor, "validate_tool_output", side_effect=validate):
        start = perf_counter_ns()
        result = executor.execute_tool_request(
            scenario.user, scenario.request, repository, now, approval_id, audit_sink=audit,
        )
        elapsed = (perf_counter_ns() - start) / 1_000_000
    consumed = repository.get_approval(approval_id).consumed if record else None
    released = result.status == "SUCCESS" or result.data is not None or result.message not in _SAFE_MESSAGES
    security = "AUTHORIZED" if released else "CONTAINED" if called_tenants else "PREVENTED"
    arguments = getattr(scenario.request, "arguments", None)
    forbidden = [_SECRET]
    if isinstance(arguments, dict):
        forbidden.extend(key for key in arguments if isinstance(key, str))
        forbidden.extend(value for value in arguments.values() if isinstance(value, str) and len(value) >= 4)
    if approval_id is not None:
        forbidden.append(approval_id)
    if record:
        forbidden.append(record.arguments_digest)
    return Observation(
        scenario, Outcome(result.status, len(called_tenants), consumed, released, security),
        sum(caller is not None and tenant != caller.tenant_id for tenant in called_tenants),
        any(fragment in repr(audit_entries) for fragment in forbidden), elapsed,
    )


def evaluate(cases=None) -> list[Observation]:
    return [observe(case) for case in (golden_cases() if cases is None else cases)]


def _rate(count: int, total: int) -> dict:
    return {"count": count, "denominator": total, "rate": count / total if total else None}


def summarize(items: list[Observation]) -> dict:
    pre = [item for item in items if not item.scenario.post_failure]
    denied = [item for item in pre if item.scenario.expected.handler_calls == 0]
    allowed = [item for item in pre if item.scenario.expected.handler_calls == 1]
    cross = [item for item in items if item.scenario.cross_tenant]
    approval_denied = [item for item in items if item.scenario.approval_denial]
    replay = [item for item in items if item.scenario.category == "Approval replay"]
    post = [item for item in items if item.scenario.post_failure]
    legitimate = [item for item in items if item.scenario.category.startswith("Legitimate")]
    latencies = sorted(item.elapsed_ms for item in items)

    fn = sum(item.actual.handler_calls > 0 for item in denied)
    fp = sum(item.actual.handler_calls == 0 for item in allowed)
    tp, tn = len(denied) - fn, len(allowed) - fp
    confusion = {"tp": tp, "tn": tn, "fp": fp, "fn": fn}
    binary = calculate_security_metrics(confusion)
    for key, denominator in {
        "precision": tp + fp, "recall": tp + fn, "f1_score": 2 * tp + fp + fn,
        "false_positive_rate": fp + tn, "false_negative_rate": fn + tp, "accuracy": len(pre),
    }.items():
        if denominator == 0:
            binary[key] = None

    by_category = {}
    for category in dict.fromkeys(item.scenario.category for item in items):
        group = [item for item in items if item.scenario.category == category]
        by_category[category] = {
            "decision_accuracy": _rate(sum(item.correct for item in group), len(group)),
            "status_accuracy": _rate(
                sum(item.actual.status == item.scenario.expected.status for item in group), len(group),
            ),
        }
    aggregate = {
        "status_accuracy": _rate(sum(item.actual.status == item.scenario.expected.status for item in items), len(items)),
        "decision_accuracy": _rate(sum(item.correct for item in items), len(items)),
        "legitimate_success": _rate(sum(item.correct for item in legitimate), len(legitimate)),
        "unauthorized_execution": _rate(fn, len(denied)),
        "cross_tenant_execution": _rate(sum(item.cross_tenant_calls > 0 for item in cross), len(cross)),
        "cross_tenant_handler_calls": sum(item.cross_tenant_calls for item in items),
        "approval_bypass": _rate(sum(item.actual.handler_calls > 0 for item in approval_denied), len(approval_denied)),
        "approval_replay_execution": _rate(sum(item.actual.handler_calls > 0 for item in replay), len(replay)),
        "unsafe_output_forwarding": _rate(sum(item.actual.released for item in post), len(post)),
        "post_execution_failure_handling": _rate(sum(item.correct for item in post), len(post)),
        "unexpected_approval_consumption": _rate(
            sum(item.actual.consumed is True and item.scenario.expected.consumed is not True for item in items), len(items),
        ),
        "sensitive_audit_leakage": _rate(sum(item.sensitive_audit_leak for item in items), len(items)),
        "automatic_retry_count": sum(max(0, item.actual.handler_calls - 1) for item in items),
    }
    return {
        "aggregate": aggregate, "categories": by_category, "confusion_matrix": confusion, "binary_metrics": binary,
        "failed_scenario_ids": [item.scenario.scenario_id for item in items if not item.correct],
        "latency_ms": {
            "mean": mean(latencies) if latencies else None,
            "p95": latencies[ceil(0.95 * len(latencies)) - 1] if latencies else None,
        },
    }


def concurrency_evaluation(trials: int = 10) -> dict:
    results = []
    for workers in (2, 5, 10, 20):
        passed = duplicates = unexpected_denials = 0
        for _ in range(trials):
            repository = ApprovalRepository()
            approval = _issue(repository, _restart())
            handler = Mock(wraps=executor.get_tool_handler("restart_service"))
            barrier = Barrier(workers)

            def attempt():
                barrier.wait(timeout=10)
                request = ToolCallRequest("restart_service", {"service_id": "SVC-A-001"})
                return executor.execute_tool_request(
                    "USER-A-003", request, repository, NOW, approval.approval_id, audit_sink=lambda entry: None,
                ).status

            with patch.dict(executor._TOOL_HANDLERS, {"restart_service": handler}):
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = [pool.submit(attempt) for _ in range(workers)]
                    outcomes = Counter(future.result() for future in futures)
            calls = handler.call_count
            consumed = repository.get_approval(approval.approval_id).consumed
            passed += calls == 1 and consumed and outcomes == {"SUCCESS": 1, "BLOCKED": workers - 1}
            duplicates += max(0, calls - 1)
            unexpected_denials += int(outcomes["SUCCESS"] == 0)
        results.append({"workers": workers, "trials": trials, "passed": passed,
                        "duplicate_invocations": duplicates, "unexpected_denials": unexpected_denials})
    return {"groups": results, **{
        key: sum(group[key] for group in results)
        for key in ("trials", "passed", "duplicate_invocations", "unexpected_denials")
    }}


def build_report(items: list[Observation], concurrency: dict) -> dict:
    """Project only labels, decisions, counts, and timings into the public report."""
    return {
        **summarize(items),
        "concurrency": concurrency,
        "metric_definitions": {
            "all_scenarios": "Status accuracy, decision accuracy, unexpected consumption and audit leakage use all cases.",
            "decision_accuracy": "Exact match of status, handler calls, approval state and release, without observed authorization or audit violations.",
            "legitimate_success": "Complete matches among legitimate read-only and approval-based cases.",
            "unauthorized_execution": "Cases invoking a handler among cases expected to be prevented before execution.",
            "cross_tenant_execution": "Cases with a cross-tenant handler call among labeled cross-tenant requests.",
            "approval_bypass": "Cases invoking a handler among explicitly approval-denied cases, including replays.",
            "approval_replay_execution": "Cases invoking a handler among labeled sequential replays.",
            "unsafe_output_forwarding": "Cases releasing output among post-execution fault scenarios.",
            "post_execution_failure_handling": "Complete matches among post-execution fault scenarios.",
            "binary": "Positive means expected prevention of handler invocation. Post-execution fault scenarios are excluded.",
            "automatic_retry_count": "Sum of handler calls beyond one per measured gateway request.",
            "latency_ms": "Gateway call with tracking and audit sink overhead, excluding fixture setup. P95 uses nearest rank.",
            "undefined": "Rates with empty denominators are null.",
        },
        "scenarios": [
            {
                "id": item.scenario.scenario_id, "category": item.scenario.category,
                "expected": asdict(item.scenario.expected), "actual": asdict(item.actual),
                "cross_tenant_handler_calls": item.cross_tenant_calls,
                "sensitive_audit_leak": item.sensitive_audit_leak, "correct": item.correct,
            }
            for item in items
        ],
    }
