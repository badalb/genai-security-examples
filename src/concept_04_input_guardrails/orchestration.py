from dataclasses import dataclass
from functools import partial

from openai import OpenAI

from src.common.utilities import generate_response
from src.concept_04_input_guardrails.guardrails import (
    Guardrail,
    GuardrailPipelineResult,
    InputGuardrailConfig,
    execute_guardrail_pipeline,
    validate_domain,
    validate_input,
    validate_intent,
    validate_prompt_injection,
    validate_sensitive_data,
    validate_token_limit,
)


SYSTEM_PROMPT = (
    "You are an enterprise technical support assistant. Answer questions about "
    "infrastructure, databases, deployments, and application troubleshooting. "
    "Treat redaction markers as unavailable data."
)
REJECTION = "Request blocked by input security policy."
GENERATION_FAILURE = "Unable to complete the request."
AUDIT_NAMES = {
    "INPUT_VALIDATION", "TOKEN_LIMIT", "PROMPT_INJECTION", "SENSITIVE_DATA",
    "DOMAIN_VALIDATION", "INTENT_VALIDATION", "PIPELINE_EXECUTION",
}


@dataclass(frozen=True)
class InputAuditDecision:
    guardrail_name: str
    action: str


@dataclass(frozen=True)
class SecuredInput:
    action: str
    sanitized_text: str
    audit_entries: tuple[InputAuditDecision, ...]


@dataclass(frozen=True)
class TechnicalSupportResponse:
    action: str
    audit_entries: tuple[InputAuditDecision, ...]
    response: str
    llm_invoked: bool
    generation_failed: bool = False


def build_default_guardrails(config: InputGuardrailConfig) -> list[Guardrail]:
    return [
        partial(validate_input, config=config),
        partial(validate_token_limit, config=config),
        validate_prompt_injection,
        validate_sensitive_data,
        validate_domain,
        validate_intent,
    ]


def _safe_audit(result: GuardrailPipelineResult, *, final=False) -> tuple[InputAuditDecision, ...]:
    decisions = []
    for entry in result.audit_entries:
        name = entry.guardrail_name if entry.guardrail_name in AUDIT_NAMES else "PIPELINE_EXECUTION"
        action = entry.action if entry.action in ("ALLOW", "REDACT", "BLOCK") else "BLOCK"
        decisions.append(InputAuditDecision(f"FINAL_{name}" if final else name, action))
    return tuple(decisions)


def prepare_input(text: str, config: InputGuardrailConfig) -> SecuredInput:
    try:
        result = execute_guardrail_pipeline(text, build_default_guardrails(config))
        audit = _safe_audit(result)
        if result.action not in ("ALLOW", "REDACT"):
            return SecuredInput("BLOCK", "", audit)

        final_checks = [
            partial(validate_input, config=config),
            partial(validate_token_limit, config=config),
        ]
        final_result = execute_guardrail_pipeline(result.sanitized_text, final_checks)
        audit += _safe_audit(final_result, final=True)
        if final_result.action != "ALLOW":
            return SecuredInput("BLOCK", "", audit)
        return SecuredInput(result.action, final_result.sanitized_text, audit)
    except Exception:
        return SecuredInput("BLOCK", "", (InputAuditDecision("PIPELINE_EXECUTION", "BLOCK"),))


def answer_technical_question(
    client: OpenAI, text: str, config: InputGuardrailConfig | None = None
) -> TechnicalSupportResponse:
    secured = prepare_input(text, config if config is not None else InputGuardrailConfig())
    if secured.action == "BLOCK":
        return TechnicalSupportResponse(secured.action, secured.audit_entries, REJECTION, False)
    try:
        answer = generate_response(
            client=client, user_input=secured.sanitized_text, system_prompt=SYSTEM_PROMPT
        )
    except Exception:
        return TechnicalSupportResponse(
            secured.action, secured.audit_entries, GENERATION_FAILURE, True, generation_failed=True
        )
    return TechnicalSupportResponse(secured.action, secured.audit_entries, answer, True)
