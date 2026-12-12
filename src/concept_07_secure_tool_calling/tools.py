"""Internal synthetic tool handlers for resources already authorized by the application.

Metadata checks here are defensive. Callers must enforce authorization and any
required approval before dispatching a handler.
"""

from .models import CUSTOMER, DEPLOYMENT, ERROR, INCIDENT, SERVICE, SUCCESS, Resource, ToolExecutionResult
from .resource_authorization import validate_resource_metadata


def _synthetic_result(
    resource: Resource, expected_type: str, message: str, **fields: str
) -> ToolExecutionResult:
    if not validate_resource_metadata(resource) or resource.resource_type != expected_type:
        return ToolExecutionResult(ERROR, "Invalid resource for this tool.", None)

    # Return the validated ID and fixed synthetic fields. Free-form resource
    # names and other repository metadata are not part of this response.
    return ToolExecutionResult(
        SUCCESS, message, {"resource_id": resource.resource_id, "simulated": True, **fields},
    )


def get_service_status(resource: Resource) -> ToolExecutionResult:
    return _synthetic_result(resource, SERVICE, "Synthetic service status.", health="healthy")


def get_incident_details(resource: Resource) -> ToolExecutionResult:
    return _synthetic_result(resource, INCIDENT, "Synthetic incident details.",
                             severity="medium", status="investigating")


def get_customer_details(resource: Resource) -> ToolExecutionResult:
    return _synthetic_result(resource, CUSTOMER, "Synthetic customer details.", account_status="active")


def restart_service(resource: Resource) -> ToolExecutionResult:
    return _synthetic_result(resource, SERVICE, "Service restart simulated.", operation="restart",
                             outcome="simulated_success")


def rollback_deployment(resource: Resource) -> ToolExecutionResult:
    return _synthetic_result(resource, DEPLOYMENT, "Deployment rollback simulated.", operation="rollback",
                             outcome="simulated_success")


def delete_customer_data(resource: Resource) -> ToolExecutionResult:
    return _synthetic_result(resource, CUSTOMER, "Customer data deletion simulated.", operation="delete_customer_data",
                             outcome="simulated_success")
