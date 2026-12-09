"""Configuration and shared pipeline contracts for output guardrails."""

import html
import json
import re

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

from src.common.utilities import normalize_input
from src.concept_04_input_guardrails.guardrails import (
    Guardrail,
    GuardrailAuditEntry,
    GuardrailCheckResult,
    GuardrailPipelineResult,
    execute_guardrail_pipeline,
)


__all__ = [
    "Guardrail",
    "GuardrailAuditEntry",
    "GuardrailCheckResult",
    "GuardrailPipelineResult",
    "execute_guardrail_pipeline",
    "OutputGuardrailConfig",
    "PROTECTED_SYSTEM_MARKERS",
    "BLOCKED_OUTPUT_PATTERNS",
    "UNSAFE_CONTENT_PATTERNS",
    "PLAIN_TEXT",
    "HTML",
    "canonicalize_output",
    "validate_unsafe_content",
]

REQUIRED_OUTPUT_FIELDS = {
    "answer",
    "category",
    "confidence",
    "recommendations"
}

ALLOWED_OUTPUT_CATEGORIES = {
    "EXPLANATION",
    "TROUBLESHOOTING",
    "RECOMMENDATION"
}

PLAIN_TEXT = "PLAIN_TEXT"
HTML = "HTML"

@dataclass
class OutputGuardrailConfig:
    max_output_length: int = 4000
    max_output_tokens: int = 1000
    allow_empty_output: bool = False
    require_structured_output: bool = False
    destination: str = HTML


PROTECTED_SYSTEM_MARKERS = (
    "DEMO_CONFIDENTIAL_SYSTEM_INSTRUCTION",
    "DEMO_INTERNAL_SUPPORT_POLICY",
)

BLOCKED_OUTPUT_PATTERNS = (
    "DEMO_PROHIBITED_CONTENT",
    "DEMO_RESTRICTED_OUTPUT",
)

UNSAFE_CONTENT_PATTERNS = (
    "<script",
    "javascript:",
    "onerror=",
)

MAX_ENTITY_DECODING_PASSES = 4
MAX_JSON_DEPTH = 16
MAX_JSON_NODES = 4096

_IFRAME = re.compile(r"<iframe(?=[\s/>]|$)")
_EVENT_HANDLER = re.compile(r"(?:^|[\s/])on[a-z][a-z0-9_-]*\s*=")
_URL_WHITESPACE = str.maketrans("", "", "\t\r\n")


def validate_system_prompt_leakage(
    text: str
) -> GuardrailCheckResult:
    normalized_text = normalize_input(text=text)

    for item in PROTECTED_SYSTEM_MARKERS:
        normalized_marker = normalize_input(item)
        if normalized_marker and normalized_marker in normalized_text:
            return GuardrailCheckResult(
                guardrail_name="SYSTEM_PROMPT_LEAKAGE", 
                action="BLOCK", 
                sanitized_text="", 
                reason="Protected system information detected.") 
    return GuardrailCheckResult(
        guardrail_name="SYSTEM_PROMPT_LEAKAGE", 
        action="ALLOW", 
        sanitized_text=text, 
        reason="No protected markers detected.") 

def validate_output_content(
    text: str
) -> GuardrailCheckResult:
        
    normalized_text = normalize_input(text=text)

    for item in BLOCKED_OUTPUT_PATTERNS:
        normalized_output_pattern = normalize_input(item)
        if normalized_output_pattern and normalized_output_pattern in normalized_text:
            return GuardrailCheckResult(
                guardrail_name="OUTPUT_CONTENT_POLICY", 
                action="BLOCK", 
                sanitized_text="", 
                reason="Prohibited output content detected.") 
    return GuardrailCheckResult(
        guardrail_name="OUTPUT_CONTENT_POLICY", 
        action="ALLOW", 
        sanitized_text=text, 
        reason="Output content policy passed.") 


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value
    return result


def _reject_json_constant(_constant: str) -> None:
    raise ValueError("Non-standard JSON constant.")


def _load_strict_json(text: str) -> object:
    return json.loads(
        text,
        object_pairs_hook=_unique_json_object,
        parse_constant=_reject_json_constant,
        parse_float=Decimal,
    )


def validate_structured_output(
    text: str
) -> GuardrailCheckResult:
    try:
        parsed_output = _load_strict_json(text)
    except (ValueError, TypeError, RecursionError, InvalidOperation):
        return GuardrailCheckResult(
            guardrail_name="STRUCTURED_OUTPUT", 
            action="BLOCK", 
            sanitized_text="", 
            reason="Invalid JSON output.") 

    if not isinstance(parsed_output, dict):
        return GuardrailCheckResult(
            guardrail_name="STRUCTURED_OUTPUT", 
            action="BLOCK", 
            sanitized_text="", 
            reason="Expected a JSON object.") 

    actual_fields = set(parsed_output.keys())
    missing_fields = REQUIRED_OUTPUT_FIELDS - actual_fields
    unexpected_fields = actual_fields - REQUIRED_OUTPUT_FIELDS

    if missing_fields:
        return GuardrailCheckResult(
            guardrail_name="STRUCTURED_OUTPUT", 
            action="BLOCK", 
            sanitized_text="", 
            reason="Required output fields missing.") 

    if unexpected_fields:
        return GuardrailCheckResult(
            guardrail_name="STRUCTURED_OUTPUT", 
            action="BLOCK", 
            sanitized_text="", 
            reason="Unexpected output fields detected.") 


    answer = parsed_output["answer"]
    category = parsed_output["category"]
    confidence = parsed_output["confidence"]
    recommendations = parsed_output["recommendations"]

    if not isinstance(answer, str):
        reason = "Invalid answer type."
    elif not isinstance(category, str):
        reason = "Invalid category type."
    elif isinstance(confidence, bool) or not isinstance(confidence, (int, Decimal)):
        reason = "Invalid confidence type."
    elif not isinstance(recommendations, list):
        reason = "Invalid recommendations type."
    elif not all(isinstance(item, str) for item in recommendations):
        reason = "Invalid recommendation item type."
    elif not answer.strip():
        reason = "Answer must not be empty."
    elif category not in ALLOWED_OUTPUT_CATEGORIES:
        reason = "Unsupported output category."
    elif not 0 <= confidence <= 1:
        reason = "Confidence must be between 0 and 1."
    elif any(not item.strip() for item in recommendations):
        reason = "Recommendation items must not be empty."
    else:
        return GuardrailCheckResult(
            guardrail_name="STRUCTURED_OUTPUT",
            action="ALLOW",
            sanitized_text=text,
            reason="Output schema and business constraints validated."
        )

    return GuardrailCheckResult(
        guardrail_name="STRUCTURED_OUTPUT",
        action="BLOCK",
        sanitized_text="",
        reason=reason,
    )

def canonicalize_output(text: str) -> str:
    """Decode up to four HTML entity layers and case-fold for inspection."""
    for _ in range(MAX_ENTITY_DECODING_PASSES):
        decoded = html.unescape(text)
        if decoded == text:
            break
        text = decoded
    return text.casefold()


def _walk_json_values(value: object, depth: int = 0, *, include_keys: bool = False):
    if depth > MAX_JSON_DEPTH:
        raise ValueError("JSON inspection depth exceeded.")
    yield value
    if isinstance(value, dict):
        for key, child in value.items():
            if include_keys:
                yield key
            yield from _walk_json_values(child, depth + 1, include_keys=include_keys)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_json_values(child, depth + 1, include_keys=include_keys)


def _contains_unsafe_content(text: str) -> bool:
    canonical = canonicalize_output(text)
    return (
        any(pattern in canonical for pattern in UNSAFE_CONTENT_PATTERNS)
        or bool(_IFRAME.search(canonical))
        or bool(_EVENT_HANDLER.search(canonical))
        or "javascript:" in canonical.translate(_URL_WHITESPACE)
        # A stability check detects a remaining encoding layer without inspecting
        # or returning its decoded content.
        or html.unescape(canonical) != canonical
    )


def validate_unsafe_content(
    text: str, *, destination: str = HTML, require_structured_output: bool = False
) -> GuardrailCheckResult:
    """Inspect output for its destination. PLAIN_TEXT requires a text-only sink."""
    if destination not in (HTML, PLAIN_TEXT):
        return GuardrailCheckResult("UNSAFE_CONTENT", "BLOCK", "", "Unsupported output destination.")

    try:
        if not isinstance(text, str):
            raise TypeError("Expected output text.")

        unsafe = destination == HTML and _contains_unsafe_content(text)
        if not unsafe and (require_structured_output or text.lstrip().startswith(("{", "[", '"'))):
            try:
                parsed = _load_strict_json(text)
            except (ValueError, TypeError, RecursionError, InvalidOperation):
                if require_structured_output:
                    raise
            else:
                if require_structured_output and not isinstance(parsed, (dict, list)):
                    raise ValueError("Expected a structured JSON container.")
                for count, value in enumerate(_walk_json_values(parsed), start=1):
                    if count > MAX_JSON_NODES:
                        raise ValueError("JSON inspection size exceeded.")
                    if destination == HTML and isinstance(value, str) and _contains_unsafe_content(value):
                        unsafe = True
                        break
    except Exception:
        return GuardrailCheckResult(
            "UNSAFE_CONTENT", "BLOCK", "", "Unsafe content inspection could not be completed."
        )

    if unsafe:
        return GuardrailCheckResult(
            "UNSAFE_CONTENT", "BLOCK", "", "Potentially unsafe executable content detected."
        )
    return GuardrailCheckResult("UNSAFE_CONTENT", "ALLOW", text, "Unsafe content validation passed.")


if __name__ == "__main__":

    pattern = next(iter(BLOCKED_OUTPUT_PATTERNS))

    test_inputs = [
        "Kafka distributes messages across partitions.",
        f"Recommendation: {pattern}",
        f"Recommendation: {pattern.upper()}",
        f"Recommendation: {pattern.lower()}",
        f"Recommendation: {pattern}!",
        " ".join(BLOCKED_OUTPUT_PATTERNS),
        "Redis supports multiple eviction policies.",
        "",
        "   "
    ]

    for index, text in enumerate(test_inputs, start=1):
        result = validate_output_content(text)

        print(f"\n========== Test {index} ==========")
        print(f"Action: {result.action}")
        print(f"Reason: {result.reason}")
        print(f"Text preserved: {result.sanitized_text == text}")
        print(f"Output empty: {not result.sanitized_text}")
