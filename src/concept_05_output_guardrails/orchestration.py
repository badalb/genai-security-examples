"""Technical support generation with input and output guardrails."""

from dataclasses import dataclass

from openai import OpenAI

from src.common.utilities import generate_response
from src.concept_04_input_guardrails.orchestration import (
    GENERATION_FAILURE,
    REJECTION,
    SYSTEM_PROMPT,
    InputAuditDecision,
    prepare_input,
)
from src.concept_04_input_guardrails.guardrails import InputGuardrailConfig
from src.concept_05_output_guardrails.guardrails import GuardrailAuditEntry, OutputGuardrailConfig
from src.concept_05_output_guardrails.pipeline import OUTPUT_REJECTION, execute_output_guardrails, is_valid_output_config


STRUCTURED_INSTRUCTIONS = (
    " Return a JSON object with answer (string), category (EXPLANATION, TROUBLESHOOTING, "
    "or RECOMMENDATION), confidence (number from 0 to 1), and recommendations (list of strings)."
)


@dataclass(frozen=True)
class GuardedSupportResponse:
    input_action: str
    output_action: str | None
    input_audit: tuple[InputAuditDecision, ...]
    output_audit: tuple[GuardrailAuditEntry, ...]
    response: str
    llm_invoked: bool
    generation_failed: bool = False


def answer_technical_question(
    client: OpenAI,
    text: str,
    *,
    input_config: InputGuardrailConfig | None = None,
    output_config: OutputGuardrailConfig | None = None,
) -> GuardedSupportResponse:
    secured = prepare_input(text, input_config if input_config is not None else InputGuardrailConfig())
    if secured.action not in ("ALLOW", "REDACT"):
        return GuardedSupportResponse("BLOCK", None, secured.audit_entries, (), REJECTION, False)

    config = output_config if output_config is not None else OutputGuardrailConfig()
    if not is_valid_output_config(config):
        audit = (GuardrailAuditEntry("OUTPUT_CONFIGURATION", "BLOCK", "Invalid output configuration."),)
        return GuardedSupportResponse(secured.action, "BLOCK", secured.audit_entries, audit, OUTPUT_REJECTION, False)
    system_prompt = SYSTEM_PROMPT + (STRUCTURED_INSTRUCTIONS if config.require_structured_output else "")
    try:
        generated = generate_response(client=client, user_input=secured.sanitized_text, system_prompt=system_prompt)
    except Exception:
        return GuardedSupportResponse(
            secured.action, None, secured.audit_entries, (), GENERATION_FAILURE, True, generation_failed=True
        )

    output = execute_output_guardrails(generated, config)
    response = output.sanitized_text if output.action in ("ALLOW", "REDACT") else OUTPUT_REJECTION
    return GuardedSupportResponse(
        secured.action, output.action, secured.audit_entries, tuple(output.audit_entries), response, True
    )
