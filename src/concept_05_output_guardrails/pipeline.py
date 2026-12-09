"""Output adapters and composition over the shared guardrail executor."""

import json
import re
from decimal import Decimal
from functools import partial

from src.concept_04_input_guardrails.guardrails import InputGuardrailConfig, is_valid, validate_input, validate_token_limit
from src.concept_05_output_guardrails.guardrails import (
    HTML,
    MAX_JSON_NODES,
    PLAIN_TEXT,
    Guardrail,
    GuardrailAuditEntry,
    GuardrailCheckResult,
    GuardrailPipelineResult,
    OutputGuardrailConfig,
    _load_strict_json,
    _walk_json_values,
    execute_guardrail_pipeline,
    validate_output_content,
    validate_structured_output,
    validate_system_prompt_leakage,
    validate_unsafe_content,
)
from src.concept_03_sensitive_data.guardrails import GuardrailResult, apply_output_guardrail


OUTPUT_REJECTION = "Response blocked by output security policy."
_CHECK_FAILURE = "Output inspection failed."
_ACTIONS = ("ALLOW", "REDACT", "BLOCK")
_JSON_CONTAINER_START = re.compile(r'\{|\[\s*(?:["{\[\]0-9-]|true\b|false\b|null\b)')
_NAMES = {
    "OUTPUT_LENGTH", "OUTPUT_TOKEN_LIMIT", "STRUCTURED_OUTPUT", "SYSTEM_PROMPT_LEAKAGE",
    "OUTPUT_CONTENT_POLICY", "UNSAFE_CONTENT", "SENSITIVE_DATA", "PIPELINE_EXECUTION",
    "OUTPUT_CONFIGURATION",
}


def is_valid_output_config(config: OutputGuardrailConfig) -> bool:
    return (
        isinstance(config, OutputGuardrailConfig)
        and type(config.max_output_length) is int and config.max_output_length >= 0
        and type(config.max_output_tokens) is int and config.max_output_tokens >= 0
        and type(config.allow_empty_output) is bool
        and type(config.require_structured_output) is bool
        and config.destination in (HTML, PLAIN_TEXT)
    )


def _block(name: str) -> GuardrailCheckResult:
    return GuardrailCheckResult(name, "BLOCK", "", _CHECK_FAILURE)


def _adapt_size_check(name: str, check, text: str, config: OutputGuardrailConfig) -> GuardrailCheckResult:
    try:
        if not is_valid_output_config(config) or not isinstance(text, str):
            return _block(name)
        result = check(text, InputGuardrailConfig(
            max_input_length=config.max_output_length,
            max_input_tokens=config.max_output_tokens,
            allow_empty_input=config.allow_empty_output,
        ))
        if is_valid(result) and result.action == "ALLOW" and result.sanitized_text == text:
            return GuardrailCheckResult(name, "ALLOW", text, "Output size check passed.")
    except Exception:
        return _block(name)
    return _block(name)


def validate_output_length(text: str, config: OutputGuardrailConfig) -> GuardrailCheckResult:
    return _adapt_size_check("OUTPUT_LENGTH", validate_input, text, config)


def validate_output_token_limit(text: str, config: OutputGuardrailConfig) -> GuardrailCheckResult:
    return _adapt_size_check("OUTPUT_TOKEN_LIMIT", validate_token_limit, text, config)


def _parse_structured(text: str, config: OutputGuardrailConfig):
    stripped = text.strip()
    if config.require_structured_output or _JSON_CONTAINER_START.match(stripped):
        parsed = _load_strict_json(text)
        if not isinstance(parsed, (dict, list)):
            raise ValueError("Expected a JSON container.")
        return parsed
    if stripped.startswith('"') and stripped.endswith('"'):
        return _load_strict_json(text)
    return None


def _structured_strings(parsed: object) -> list[str]:
    values = []
    for count, value in enumerate(_walk_json_values(parsed, include_keys=True), start=1):
        if count > MAX_JSON_NODES:
            raise ValueError("JSON inspection size exceeded.")
        if isinstance(value, str):
            values.append(value)
    return values


def _inspect_decoded(text: str, *, check: Guardrail, name: str, config: OutputGuardrailConfig) -> GuardrailCheckResult:
    try:
        # Inspect the raw response as well as decoded values and keys.
        values = _structured_strings(_parse_structured(text, config))
        for value in (text, *values):
            result = check(value)
            if not is_valid(result) or result.action != "ALLOW" or result.sanitized_text != value:
                return _block(name)
    except Exception:
        return _block(name)
    return GuardrailCheckResult(name, "ALLOW", text, "Output inspection passed.")


def _sanitize_string(text: str) -> str:
    result = apply_output_guardrail(text)
    if (
        not isinstance(result, GuardrailResult)
        or result.action not in ("ALLOW", "REDACT")
        or not isinstance(result.sanitized_text, str)
        or not isinstance(result.reason, str)
        or not isinstance(result.detected_types, list)
        or not all(isinstance(kind, str) for kind in result.detected_types)
        or (result.action == "ALLOW") != (result.sanitized_text == text)
    ):
        raise ValueError("Sensitive data inspection rejected the text.")
    return result.sanitized_text


def _sanitize_json(value):
    if isinstance(value, str):
        return _sanitize_string(value)
    if isinstance(value, list):
        return [_sanitize_json(item) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if _sanitize_string(key) != key:
                raise ValueError("Sensitive JSON field name.")
            result[key] = _sanitize_json(item)
        return result
    if (type(value) is int or isinstance(value, Decimal)) and _sanitize_string(str(value)) != str(value):
        raise ValueError("Sensitive JSON number cannot be redacted without changing its type.")
    return value


def _serialize_json(value) -> str:
    # The strict parser creates Decimal values. Emit their exact JSON numeric
    # representation while delegating string escaping to the standard encoder.
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize_json(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(
            json.dumps(key) + ":" + _serialize_json(item) for key, item in value.items()
        ) + "}"
    return json.dumps(value, allow_nan=False)


def validate_output_sensitive_data(
    text: str, config: OutputGuardrailConfig
) -> GuardrailCheckResult:
    name = "SENSITIVE_DATA"
    try:
        if not is_valid_output_config(config) or not isinstance(text, str):
            return _block(name)
        parsed = _parse_structured(text, config)
        if parsed is None:
            sanitized = _sanitize_string(text)
        else:
            _structured_strings(parsed)  # Enforce traversal limits before recursive transformation.
            masked = _sanitize_json(parsed)
            sanitized = text if masked == parsed else _serialize_json(masked)
    except Exception:
        return _block(name)
    action = "ALLOW" if sanitized == text else "REDACT"
    return GuardrailCheckResult(name, action, sanitized, "Sensitive data check completed.")


def _checks(config: OutputGuardrailConfig) -> list[Guardrail]:
    checks = [
        partial(validate_output_length, config=config),
        partial(validate_output_token_limit, config=config),
    ]
    if config.require_structured_output:
        checks.append(validate_structured_output)
    checks.extend([
        partial(_inspect_decoded, check=validate_system_prompt_leakage,
                name="SYSTEM_PROMPT_LEAKAGE", config=config),
        partial(_inspect_decoded, check=validate_output_content,
                name="OUTPUT_CONTENT_POLICY", config=config),
        partial(validate_unsafe_content, destination=config.destination,
                require_structured_output=config.require_structured_output),
        partial(validate_output_sensitive_data, config=config),
    ])
    return checks


def _safe_audit(entries: list[GuardrailAuditEntry], *, final: bool = False) -> list[GuardrailAuditEntry]:
    return [
        GuardrailAuditEntry(
            ("FINAL_" if final else "") + (
                entry.guardrail_name if entry.guardrail_name in _NAMES else "PIPELINE_EXECUTION"
            ),
            entry.action if entry.action in _ACTIONS else "BLOCK",
            "Output guardrail decision.",
        )
        for entry in entries
    ]


def _blocked_pipeline(audit: list[GuardrailAuditEntry]) -> GuardrailPipelineResult:
    return GuardrailPipelineResult("BLOCK", "", audit, OUTPUT_REJECTION)


def execute_output_guardrails(
    text: str, config: OutputGuardrailConfig | None = None
) -> GuardrailPipelineResult:
    config = config if config is not None else OutputGuardrailConfig()
    audit = []
    try:
        if not is_valid_output_config(config):
            audit.append(GuardrailAuditEntry("OUTPUT_CONFIGURATION", "BLOCK", _CHECK_FAILURE))
            return _blocked_pipeline(audit)
        checks = _checks(config)
        result = execute_guardrail_pipeline(text, checks)
        audit.extend(_safe_audit(result.audit_entries))
        if result.action == "ALLOW" and result.sanitized_text == text:
            return GuardrailPipelineResult("ALLOW", text, audit, "Output validated.")
        if result.action == "REDACT":
            final = execute_guardrail_pipeline(result.sanitized_text, checks)
            audit.extend(_safe_audit(final.audit_entries, final=True))
            if final.action == "ALLOW" and final.sanitized_text == result.sanitized_text:
                return GuardrailPipelineResult("REDACT", final.sanitized_text, audit, "Output redacted and validated.")
        return _blocked_pipeline(audit)
    except Exception:
        audit.append(GuardrailAuditEntry("PIPELINE_EXECUTION", "BLOCK", _CHECK_FAILURE))
        return _blocked_pipeline(audit)
