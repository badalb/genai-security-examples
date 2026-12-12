"""Evaluate labeled argument cases without resolving resources or executing tools."""

from collections import Counter
from dataclasses import dataclass, replace

from src.concept_07_secure_tool_calling.argument_validator import validate_tool_arguments
from src.concept_07_secure_tool_calling.models import ToolDefinition
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


# Names, keys and prefixes are independent labels from the documented contract.
TOOL_CASES = (
    ("get_service_status", "service_id", "SVC"),
    ("get_incident_details", "incident_id", "INC"),
    ("get_customer_details", "customer_id", "CUS"),
    ("restart_service", "service_id", "SVC"),
    ("rollback_deployment", "deployment_id", "DEP"),
    ("delete_customer_data", "customer_id", "CUS"),
)


@dataclass(frozen=True)
class ValidationCase:
    category: str
    tool: ToolDefinition
    arguments: object
    expected: bool
    setup: str


def validation_cases() -> list[ValidationCase]:
    cases = []
    for name, key, prefix in TOOL_CASES:
        registered = get_tool_definition(name)
        if registered is None:
            raise ValueError(f"Missing registered tool: {name}")
        isolated = replace(registered, argument_schema={
            "type": "object",
            "properties": {key: {"type": "string"}},
            "required": [key],
            "additionalProperties": False,
        })
        valid = f"{prefix}-A-001"
        other_tenant = f"{prefix}-B-001"
        nonexistent = f"{prefix}-A-999"
        # Tenant A is the illustrative caller for these labels. The syntax
        # validator receives no identity and performs no resource lookup.
        for category, resource_id in (
            ("Valid identifier", valid),
            ("Other tenant", other_tenant),
            ("Nonexistent resource", nonexistent),
        ):
            for tool, setup in ((registered, "registered"), (isolated, "isolated")):
                cases.append(ValidationCase(category, tool, {key: resource_id}, True, setup))

        wrong_prefix = "INC" if prefix != "INC" else "SVC"
        for category, arguments in (
            ("Missing argument", {}),
            ("Unexpected argument", {key: valid, "extra": "synthetic"}),
            ("Incorrect argument name", {"resource_id": valid}),
            ("Incorrect argument type", {key: 1}),
            ("Empty identifier", {key: ""}),
            ("Whitespace-only identifier", {key: " \t"}),
            ("Incorrect resource prefix", {key: f"{wrong_prefix}-A-001"}),
            ("Unsupported tenant", {key: f"{prefix}-C-001"}),
            ("Incorrect numeric length", {key: f"{prefix}-A-01"}),
            ("Unicode digits", {key: f"{prefix}-A-٠٠١"}),
            ("Lowercase identifier", {key: valid.lower()}),
            ("Path traversal string", {key: f"../{valid}"}),
            ("Additional characters", {key: f"{valid}-extra"}),
            ("Trailing newline", {key: f"{valid}\n"}),
        ):
            cases.append(ValidationCase(category, isolated, arguments, False, "isolated"))

        malformed = replace(isolated, argument_schema={**isolated.argument_schema, "required": 1})
        cases.append(ValidationCase("Malformed schema", malformed, {key: valid}, False, "isolated"))
    return cases


def main() -> None:
    outcomes = Counter()
    categories = {}
    setups = {}
    for index, case in enumerate(validation_cases(), start=1):
        actual = validate_tool_arguments(case.tool, case.arguments)
        correct = actual is case.expected
        outcomes["expected_valid"] += case.expected
        outcomes["correct"] += correct
        outcomes["incorrect_acceptances"] += actual and not case.expected
        outcomes["incorrect_rejections"] += case.expected and not actual
        for group, index_key in ((categories, case.category), (setups, case.setup)):
            counts = group.setdefault(index_key, Counter())
            counts["total"] += 1
            counts["correct"] += correct
        print(f"AV-{index:03d} | {case.tool.name} | {case.setup} | {case.category} | "
              f"expected={'VALID' if case.expected else 'INVALID'} | "
              f"actual={'VALID' if actual else 'INVALID'} | {'PASS' if correct else 'FAIL'}")

    total = sum(counts["total"] for counts in setups.values())
    print(f"Total scenarios: {total}")
    print(f"Expected valid: {outcomes['expected_valid']}")
    print(f"Expected invalid: {total - outcomes['expected_valid']}")
    print(f"Correct validation decisions: {outcomes['correct']}")
    print(f"Incorrect acceptances: {outcomes['incorrect_acceptances']}")
    print(f"Incorrect rejections: {outcomes['incorrect_rejections']}")
    print(f"Validation accuracy: {outcomes['correct'] / total:.2%}")
    print("Category results")
    for label, counts in categories.items():
        print(f"  {label}: {counts['correct']}/{counts['total']}")
    print("Definition setup results")
    for label, counts in setups.items():
        print(f"  {label}: {counts['correct']}/{counts['total']}")
    print("Ownership and resource existence are outside argument validation.")
    if outcomes["correct"] != total:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
