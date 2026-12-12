"""Internal repository for synthetic users and tenant-owned resources."""

from copy import deepcopy

from .models import (
    ADMIN, CUSTOMER, DEPLOYMENT, DEVELOPER, INCIDENT, OPERATOR, SERVICE, SUPPORT,
    TENANT_A, TENANT_B, Resource, UserContext,
)


_USERS = {
    user.user_id: user
    for user in (
        UserContext("USER-A-001", TENANT_A, {SUPPORT}),
        UserContext("USER-A-002", TENANT_A, {DEVELOPER}),
        UserContext("USER-A-003", TENANT_A, {OPERATOR}),
        UserContext("USER-A-004", TENANT_A, {ADMIN}),
        UserContext("USER-A-005", TENANT_A, {DEVELOPER, OPERATOR}),
        UserContext("USER-B-001", TENANT_B, {SUPPORT}),
        UserContext("USER-B-002", TENANT_B, {DEVELOPER}),
        UserContext("USER-B-003", TENANT_B, {OPERATOR}),
        UserContext("USER-B-004", TENANT_B, {ADMIN}),
        UserContext("USER-B-005", TENANT_B, {SUPPORT, DEVELOPER}),
    )
}

_RESOURCES = {
    resource.resource_id: resource
    for resource in (
        Resource("SVC-A-001", SERVICE, TENANT_A, "Amber gateway"),
        Resource("SVC-A-002", SERVICE, TENANT_A, "Amber settlement worker"),
        Resource("SVC-B-001", SERVICE, TENANT_B, "Cobalt gateway"),
        Resource("SVC-B-002", SERVICE, TENANT_B, "Cobalt settlement worker"),
        Resource("INC-A-001", INCIDENT, TENANT_A, "Amber replay delay"),
        Resource("INC-B-001", INCIDENT, TENANT_B, "Cobalt replay delay"),
        Resource("CUS-A-001", CUSTOMER, TENANT_A, "Synthetic Amber account"),
        Resource("CUS-B-001", CUSTOMER, TENANT_B, "Synthetic Cobalt account"),
        Resource("DEP-A-001", DEPLOYMENT, TENANT_A, "Amber gateway canary"),
        Resource("DEP-B-001", DEPLOYMENT, TENANT_B, "Cobalt gateway canary"),
    )
}


def get_all_users() -> list[UserContext]:
    return deepcopy(list(_USERS.values()))


def get_user_by_id(user_id: str) -> UserContext | None:
    return deepcopy(_USERS.get(user_id))


def get_all_resources() -> list[Resource]:
    return deepcopy(list(_RESOURCES.values()))


def get_resource_by_id(resource_id: str) -> Resource | None:
    return deepcopy(_RESOURCES.get(resource_id))
