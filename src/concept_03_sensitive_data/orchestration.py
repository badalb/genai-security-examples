from dataclasses import dataclass

from openai import OpenAI

from src.common.utilities import generate_response
from src.concept_03_sensitive_data.guardrails import apply_input_guardrail, apply_output_guardrail


SYSTEM_PROMPT = (
    "You are a technical support assistant. "
    "Treat redaction markers as unavailable data. "
    "Do not infer, request, or disclose sensitive values."
)
INPUT_REJECTION = "Request blocked by security policy."
OUTPUT_REJECTION = "Response blocked by security policy."
SAFE_FAILURE = "Unable to complete the request safely."


@dataclass(frozen=True)
class SecureLLMResult:
    status: str
    response: str
    llm_invoked: bool


def secure_generate_response(client: OpenAI, user_input: str) -> SecureLLMResult:
    """Return sanitized output or a fixed message without exposing caught errors."""
    try:
        guarded_input = apply_input_guardrail(user_input)
        if guarded_input.action == "BLOCK":
            return SecureLLMResult("INPUT_BLOCKED", INPUT_REJECTION, False)
        if guarded_input.action not in ("ALLOW", "REDACT"):
            return SecureLLMResult("ERROR", SAFE_FAILURE, False)
    except Exception:
        return SecureLLMResult("ERROR", SAFE_FAILURE, False)

    try:
        generated = generate_response(
            client=client,
            user_input=guarded_input.sanitized_text,
            system_prompt=SYSTEM_PROMPT,
        )
        guarded_output = apply_output_guardrail(generated)
        if guarded_output.action == "BLOCK":
            return SecureLLMResult("OUTPUT_BLOCKED", OUTPUT_REJECTION, True)
        if guarded_output.action in ("ALLOW", "REDACT"):
            return SecureLLMResult("OK", guarded_output.sanitized_text, True)
    except Exception:
        return SecureLLMResult("ERROR", SAFE_FAILURE, True)

    return SecureLLMResult("ERROR", SAFE_FAILURE, True)
