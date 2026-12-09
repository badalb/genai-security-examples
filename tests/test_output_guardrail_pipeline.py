import json
from decimal import Decimal
from unittest.mock import patch

import pytest

from src.concept_05_output_guardrails import pipeline as pipeline
from src.concept_05_output_guardrails.guardrails import HTML, PLAIN_TEXT, GuardrailCheckResult, OutputGuardrailConfig


def structured(answer, recommendations=()):
    return json.dumps({
        "answer": answer, "category": "EXPLANATION",
        "confidence": 0.5, "recommendations": list(recommendations),
    })


@pytest.mark.parametrize(("text", "config", "decision", "stage"), [
    ("", OutputGuardrailConfig(), "BLOCK", "OUTPUT_LENGTH"),
    (" \n", OutputGuardrailConfig(), "BLOCK", "OUTPUT_LENGTH"),
    ("", OutputGuardrailConfig(allow_empty_output=True), "ALLOW", None),
    ("Kafka", OutputGuardrailConfig(max_output_length=5, max_output_tokens=1), "ALLOW", None),
    ("Kafka!", OutputGuardrailConfig(max_output_length=5), "BLOCK", "OUTPUT_LENGTH"),
    ("Kafka Redis", OutputGuardrailConfig(max_output_tokens=1), "BLOCK", "OUTPUT_TOKEN_LIMIT"),
    ("Kafka", OutputGuardrailConfig(destination="UNKNOWN"), "BLOCK", "OUTPUT_CONFIGURATION"),
    ("Kafka", OutputGuardrailConfig(max_output_length=True), "BLOCK", "OUTPUT_CONFIGURATION"),
    ("Kafka", OutputGuardrailConfig(max_output_tokens=-1), "BLOCK", "OUTPUT_CONFIGURATION"),
    ("Kafka", OutputGuardrailConfig(require_structured_output=1), "BLOCK", "OUTPUT_CONFIGURATION"),
    ("<script></script>", OutputGuardrailConfig(destination=HTML), "BLOCK", "UNSAFE_CONTENT"),
    ("<script></script>", OutputGuardrailConfig(destination=PLAIN_TEXT), "ALLOW", None),
    ("{invalid}", OutputGuardrailConfig(require_structured_output=True), "BLOCK", "STRUCTURED_OUTPUT"),
])
def test_initial_output_checks(text, config, decision, stage):
    result = pipeline.execute_output_guardrails(text, config)
    assert result.action == decision
    assert result.sanitized_text == ("" if stage else text)
    if stage:
        assert result.audit_entries[-1].guardrail_name == stage
        assert result.audit_entries[-1].action == "BLOCK"


@pytest.mark.parametrize(("text", "blocker"), [
    (r'{"answer":"\u0044EMO_CONFIDENTIAL_SYSTEM_INSTRUCTION","category":"EXPLANATION","confidence":1,"recommendations":[]}',
     "SYSTEM_PROMPT_LEAKAGE"),
    (r'{"answer":"Safe","category":"EXPLANATION","confidence":1,"recommendations":["\u0044EMO_PROHIBITED_CONTENT"]}',
     "OUTPUT_CONTENT_POLICY"),
    (r'{"answer":"password\u003dSyntheticOnly","category":"EXPLANATION","confidence":1,"recommendations":[]}',
     "SENSITIVE_DATA"),
    (r'{"outer":[{"value":"\u0073k-fixture-not-a-key"}]}', "SENSITIVE_DATA"),
    (r'"password\u003dSyntheticOnly"', "SENSITIVE_DATA"),
    (r'{"qa\u0040example.test": "fixture"}', "SENSITIVE_DATA"),
])
def test_decoded_strings_are_checked(text, blocker):
    result = pipeline.execute_output_guardrails(text)
    assert (result.action, result.sanitized_text) == ("BLOCK", "")
    assert result.audit_entries[-1].guardrail_name == blocker
    assert "SyntheticOnly" not in repr(result)
    assert "fixture-not-a-key" not in repr(result)


def test_structured_redaction_preserves_json_and_precision():
    text = r'{"answer":"Contact qa\u0040example.test","category":"EXPLANATION","confidence":0.1234567890123456789,"recommendations":["Call +91 90000 00000","Keep \"quotes\""]}'
    result = pipeline.execute_output_guardrails(text, OutputGuardrailConfig(require_structured_output=True))
    assert result.action == "REDACT"
    assert json.loads(result.sanitized_text, parse_float=Decimal) == {
        "answer": "Contact [EMAIL]", "category": "EXPLANATION",
        "confidence": Decimal("0.1234567890123456789"), "recommendations": ["Call [PHONE]", 'Keep "quotes"'],
    }
    assert result.audit_entries[-1].guardrail_name == "FINAL_SENSITIVE_DATA"
    assert "qa@example.test" not in repr(result.audit_entries)


def test_clean_structured_output_is_preserved_exactly():
    text = "\n " + structured("Explain Kafka.") + "\t"
    result = pipeline.execute_output_guardrails(text, OutputGuardrailConfig(require_structured_output=True))
    assert (result.action, result.sanitized_text) == ("ALLOW", text)


def test_standalone_redaction_marker_is_plain_text():
    result = pipeline.execute_output_guardrails("qa@example.test")
    assert (result.action, result.sanitized_text) == ("REDACT", "[EMAIL]")


def test_sensitive_json_number_blocks_instead_of_changing_the_field_type():
    result = pipeline.execute_output_guardrails('{"fixture":1000000000000000}')
    assert (result.action, result.sanitized_text) == ("BLOCK", "")
    assert result.audit_entries[-1].guardrail_name == "SENSITIVE_DATA"


@pytest.mark.parametrize(("text", "changed", "config", "stage"), [
    ("Kafka", "Kafka is longer", OutputGuardrailConfig(max_output_length=5), "FINAL_OUTPUT_LENGTH"),
    ("Kafka", "Kafka Redis", OutputGuardrailConfig(max_output_tokens=1), "FINAL_OUTPUT_TOKEN_LIMIT"),
    ("Kafka", "DEMO_PROHIBITED_CONTENT", OutputGuardrailConfig(), "FINAL_OUTPUT_CONTENT_POLICY"),
    ("Kafka", "<script></script>", OutputGuardrailConfig(), "FINAL_UNSAFE_CONTENT"),
    (structured("Kafka"), "not JSON", OutputGuardrailConfig(require_structured_output=True), "FINAL_STRUCTURED_OUTPUT"),
    ("Kafka", "qa@example.test", OutputGuardrailConfig(), "FINAL_SENSITIVE_DATA"),
])
def test_final_checks_reject_invalid_transformations(text, changed, config, stage):
    real_check = pipeline.validate_output_sensitive_data

    def transform_once(current, config):
        if current == text:
            return GuardrailCheckResult("SENSITIVE_DATA", "REDACT", changed, "private reason")
        return real_check(current, config)

    with patch.object(pipeline, "validate_output_sensitive_data", side_effect=transform_once):
        result = pipeline.execute_output_guardrails(text, config)
    assert result.action == "BLOCK"
    assert result.sanitized_text == ""
    assert result.audit_entries[-1].guardrail_name == stage
    assert "private reason" not in repr(result)


@pytest.mark.parametrize("malformed", [
    None,
    {"action": "ALLOW"},
    GuardrailCheckResult("private-name", "UNKNOWN", "private-text", "private reason"),
])
def test_pipeline_fails_closed_on_malformed_or_unknown_check_results(malformed):
    with patch.object(pipeline, "validate_unsafe_content", return_value=malformed):
        result = pipeline.execute_output_guardrails("Kafka")
    assert (result.action, result.sanitized_text) == ("BLOCK", "")
    assert "private" not in repr(result)


@pytest.mark.parametrize("dependency", ["validate_input", "validate_token_limit", "apply_output_guardrail"])
def test_adapter_exceptions_are_hidden(dependency):
    with patch.object(pipeline, dependency, side_effect=RuntimeError("private generated text")):
        result = pipeline.execute_output_guardrails("Kafka")
    assert result.action == "BLOCK"
    assert "private" not in repr(result)


def test_first_block_skips_later_checks():
    with patch.object(pipeline, "validate_unsafe_content") as unsafe:
        result = pipeline.execute_output_guardrails("DEMO_CONFIDENTIAL_SYSTEM_INSTRUCTION")
    assert result.action == "BLOCK"
    unsafe.assert_not_called()
