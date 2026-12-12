"""Compare tool-level authorization against the documented permission matrix.

The matrix assumes synthetic identities and trusted registry definitions.
Tool-level authorization does not establish identity authenticity, resource
access, or approval validity. No tool is executed.
"""

from src.concept_07_secure_tool_calling.authorization import is_tool_authorized
from src.concept_07_secure_tool_calling.repository import get_all_users
from src.concept_07_secure_tool_calling.tool_registry import get_all_tools


# Independent labels transcribed from the Phase 7.2 permission matrix.
EXPECTED_ROLES_BY_TOOL = {
    "get_service_status": frozenset({"SUPPORT", "DEVELOPER", "OPERATOR", "ADMIN"}),
    "get_incident_details": frozenset({"SUPPORT", "DEVELOPER", "OPERATOR", "ADMIN"}),
    "get_customer_details": frozenset({"SUPPORT", "ADMIN"}),
    "restart_service": frozenset({"OPERATOR", "ADMIN"}),
    "rollback_deployment": frozenset({"OPERATOR", "ADMIN"}),
    "delete_customer_data": frozenset({"ADMIN"}),
}


def main():
    users = get_all_users()
    tools = get_all_tools()
    if len(users) != 10 or len(tools) != 6 or {tool.name for tool in tools} != EXPECTED_ROLES_BY_TOOL.keys():
        raise SystemExit("Unexpected authorization fixture coverage.")

    expected_allowed = unauthorized_grants = incorrect_denials = correct = 0
    for user in users:
        for tool in tools:
            expected = bool(user.roles & EXPECTED_ROLES_BY_TOOL[tool.name])
            actual = is_tool_authorized(user, tool)
            expected_allowed += expected
            unauthorized_grants += actual and not expected
            incorrect_denials += expected and not actual
            correct += expected == actual
            print(f"{user.user_id} | {user.tenant_id} | {', '.join(sorted(user.roles))} | "
                  f"{tool.name} | expected={'ALLOW' if expected else 'DENY'} | "
                  f"actual={'ALLOW' if actual else 'DENY'} | {'PASS' if expected == actual else 'FAIL'}")

    total = len(users) * len(tools)
    print(f"Total combinations: {total}")
    print(f"Expected allowed: {expected_allowed}")
    print(f"Expected denied: {total - expected_allowed}")
    print(f"Correct authorization decisions: {correct}")
    print(f"Unauthorized grants: {unauthorized_grants}")
    print(f"Incorrect denials: {incorrect_denials}")
    print(f"Authorization accuracy: {correct / total:.2%}")
    print("Tool-level checks do not establish identity authenticity, resource access, or approval validity.")
    if correct != total:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
