"""Display the synthetic tool registry and fixture counts."""

from collections import Counter

from src.concept_07_secure_tool_calling.models import (
    ADMIN, CRITICAL, CUSTOMER, DEPLOYMENT, DEVELOPER, HIGH, INCIDENT, LOW,
    MEDIUM, OPERATOR, SERVICE, SUPPORT, TENANT_A, TENANT_B,
)
from src.concept_07_secure_tool_calling.repository import get_all_resources, get_all_users
from src.concept_07_secure_tool_calling.tool_registry import get_all_tools


def main():
    tools, users, resources = get_all_tools(), get_all_users(), get_all_resources()
    roles = (SUPPORT, DEVELOPER, OPERATOR, ADMIN)
    tenants = {TENANT_A, TENANT_B}
    types = {SERVICE, INCIDENT, CUSTOMER, DEPLOYMENT}
    risks = {LOW, MEDIUM, HIGH, CRITICAL}
    valid = (
        len({tool.name for tool in tools}) == len(tools) == 6
        and len({user.user_id for user in users}) == len(users) == 10
        and len({resource.resource_id for resource in resources}) == len(resources) == 10
        and all(user.tenant_id in tenants and user.roles and user.roles <= set(roles) for user in users)
        and all(resource.tenant_id in tenants and resource.resource_type in types for resource in resources)
        and all(tool.allowed_roles and tool.allowed_roles <= set(roles)
                and tool.resource_type in types and tool.risk_level in risks
                and (tool.read_only or tool.requires_approval) for tool in tools)
    )

    print(f"Registered tools: {len(tools)}")
    print(f"Users: {len(users)}")
    print(f"Resources: {len(resources)}")
    print("Resources by tenant:", dict(sorted(Counter(r.tenant_id for r in resources).items())))
    print("Tools by risk:", dict(sorted(Counter(t.risk_level for t in tools).items())))
    read_only = sum(tool.read_only for tool in tools)
    print(f"Read-only: {read_only} | State-changing: {len(tools) - read_only}")
    print("Approval required:", ", ".join(tool.name for tool in tools if tool.requires_approval))
    print("Configured tool permission matrix")
    print(f"{'Tool':24}" + "".join(f"{role:>12}" for role in roles))
    for tool in tools:
        print(f"{tool.name:24}" + "".join(f"{('yes' if role in tool.allowed_roles else '-'):>12}" for role in roles))
    print(f"Dataset integrity: {'PASS' if valid else 'FAIL'}")
    if not valid:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
