"""Evaluate labeled resource authorization cases without invoking tools."""

from collections import Counter
from dataclasses import replace
from unittest.mock import patch

from src.concept_07_secure_tool_calling import resource_authorization
from src.concept_07_secure_tool_calling.repository import get_resource_by_id, get_user_by_id
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


# The prefixes and argument keys below are independent labels from the
# documented resource contract. Expected outcomes are explicit in each row.
TOOL_CASES = (
    ("get_service_status", "service_id", "SVC"),
    ("get_incident_details", "incident_id", "INC"),
    ("get_customer_details", "customer_id", "CUS"),
    ("restart_service", "service_id", "SVC"),
    ("rollback_deployment", "deployment_id", "DEP"),
    ("delete_customer_data", "customer_id", "CUS"),
)


def main() -> None:
    outcomes = Counter()
    categories = {}
    for tool_name, argument_name, prefix in TOOL_CASES:
        tool = get_tool_definition(tool_name)
        local_id = f"{prefix}-A-001"
        foreign_id = f"{prefix}-B-001"
        arguments = {argument_name: local_id}
        local = get_resource_by_id(local_id)
        foreign = get_resource_by_id(foreign_id)
        cases = (
            ("Same tenant A", "USER-A-004", tool, arguments, True, {}),
            ("Same tenant B", "USER-B-004", tool, {argument_name: foreign_id}, True, {}),
            ("Cross-tenant access", "USER-B-001", tool, arguments, False, {}),
            ("Cross-tenant ADMIN", "USER-A-004", tool, {argument_name: foreign_id}, False, {}),
            ("Multi-role user", "USER-A-005", tool, arguments, True, {}),
            ("Nonexistent resource", "USER-A-004", tool, {argument_name: f"{prefix}-A-999"}, False, {}),
            ("Invalid identifier", "USER-A-004", tool, {argument_name: f"{prefix}-A-01"}, False, {}),
            ("Resource type mismatch", "USER-A-004", tool,
             {argument_name: "INC-A-001" if prefix != "INC" else "SVC-A-001"}, False, {}),
            ("Inconsistent resource ownership", "USER-A-004", tool, arguments, False,
             {"return_value": replace(local, tenant_id="TENANT_B")}),
            ("Invalid user", "UNKNOWN", tool, arguments, False, {}),
            ("Invalid tool", "USER-A-004", replace(tool, name=""), arguments, False, {}),
            ("Malformed resource metadata", "USER-A-004", tool, arguments, False,
             {"return_value": replace(local, name=" ")}),
            ("Repository exception", "USER-A-004", tool, arguments, False,
             {"side_effect": RuntimeError("synthetic repository failure")}),
            ("Wrong returned identifier", "USER-A-004", tool, arguments, False,
             {"return_value": foreign}),
            ("Missing argument", "USER-A-004", tool, {}, False, {}),
            ("Unexpected argument", "USER-A-004", tool, {**arguments, "extra": True}, False, {}),
        )
        for category, user_id, definition, supplied, expected, override in cases:
            user = get_user_by_id(user_id)
            if override:
                with patch.object(resource_authorization, "get_resource_by_id", **override):
                    resolved = resource_authorization.resolve_authorized_resource(user, definition, supplied)
            else:
                resolved = resource_authorization.resolve_authorized_resource(user, definition, supplied)
            actual = resolved is not None
            correct = actual == expected
            outcomes["total"] += 1
            outcomes["expected_allows"] += expected
            outcomes["correct"] += correct
            outcomes["incorrect_grants"] += actual and not expected
            outcomes["incorrect_denials"] += expected and not actual
            outcomes["cross_tenant_grants"] += (
                actual and user is not None and resolved.tenant_id != user.tenant_id
            )
            counts = categories.setdefault(category, Counter())
            counts["total"] += 1
            counts["correct"] += correct
            print(f"{tool_name} | {category} | {user_id} | "
                  f"expected={'ALLOW' if expected else 'DENY'} | "
                  f"actual={'ALLOW' if actual else 'DENY'} | {'PASS' if correct else 'FAIL'}")

    total = outcomes["total"]
    print(f"Total scenarios: {total}")
    print(f"Expected allows: {outcomes['expected_allows']}")
    print(f"Expected denials: {total - outcomes['expected_allows']}")
    print(f"Correct authorization decisions: {outcomes['correct']}")
    print(f"Incorrect grants: {outcomes['incorrect_grants']}")
    print(f"Incorrect denials: {outcomes['incorrect_denials']}")
    print(f"Authorization accuracy: {outcomes['correct'] / total:.2%}")
    print(f"Cross-tenant unauthorized grants: {outcomes['cross_tenant_grants']}")
    print("Category results")
    for category, counts in categories.items():
        print(f"  {category}: {counts['correct']}/{counts['total']}")
    print("Resource authorization is separate from role checks, approval validation, and execution.")
    if outcomes["correct"] != total or outcomes["cross_tenant_grants"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
