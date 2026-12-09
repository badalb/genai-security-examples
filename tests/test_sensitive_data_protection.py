from unittest.mock import Mock, patch

import pytest

from src.concept_03_sensitive_data import orchestration as workflow
from src.concept_03_sensitive_data import guardrails as core


@pytest.mark.parametrize(("kind", "value", "input_action", "output_action"), [
    ("EMAIL", "qa@example.test", "REDACT", "REDACT"),
    ("PHONE", "+91 90000 00000", "REDACT", "REDACT"),
    ("CREDIT_CARD", "0000000000000000", "BLOCK", "REDACT"),
    ("AADHAAR", "0000 0000 0000", "BLOCK", "REDACT"),
    ("API_KEY", "sk-fixture-example-only", "BLOCK", "BLOCK"),
    ("PASSWORD", "password=FixtureOnly", "BLOCK", "BLOCK"),
])
def test_detected_spans_and_policies(kind, value, input_action, output_action):
    prefix = "Record: "
    text = f"{prefix}{value}; keep suffix"
    assert core.detect_sensitive_data(text) == [
        core.SensitiveDataMatch(kind, len(prefix), len(prefix) + len(value), f"[{kind}]")
    ]
    for guardrail, action in [
        (core.apply_input_guardrail, input_action),
        (core.apply_output_guardrail, output_action),
    ]:
        result = guardrail(text)
        assert result.action == action
        assert result.detected_types == [kind]
        assert value not in repr(result)
        expected = "" if action == "BLOCK" else f"{prefix}[{kind}]; keep suffix"
        assert result.sanitized_text == expected


@pytest.mark.parametrize("text", ["", "Kafka consumer lag is increasing."])
def test_clean_or_empty_input(text):
    assert core.detect_sensitive_data(text) == []
    for guardrail in (core.apply_input_guardrail, core.apply_output_guardrail):
        assert guardrail(text) == core.GuardrailResult("ALLOW", text, [], "Nothing to sanitize")


def test_multiple_and_repeated_values_preserve_surrounding_text():
    text = "From a@example.test to b@example.test; call +91 90000 00000, then retry."
    result = core.apply_input_guardrail(text)
    assert result.action == "REDACT"
    assert result.detected_types == ["EMAIL", "PHONE"]
    assert result.sanitized_text == "From [EMAIL] to [EMAIL]; call [PHONE], then retry."


EMAIL = core.SensitiveDataMatch("EMAIL", 2, 8, "[EMAIL]")
CONTAINED = core.SensitiveDataMatch("PHONE", 2, 5, "[PHONE]")
ADJACENT = core.SensitiveDataMatch("PHONE", 8, 10, "[PHONE]")
SEPARATE = core.SensitiveDataMatch("PHONE", 9, 12, "[PHONE]")
PARTIAL = core.SensitiveDataMatch("PHONE", 6, 10, "[PHONE]")
CHAIN = core.SensitiveDataMatch("PASSWORD", 9, 13, "[PASSWORD]")


@pytest.mark.parametrize(("matches", "expected"), [
    pytest.param([SEPARATE, EMAIL], [EMAIL, SEPARATE], id="non-overlapping"),
    pytest.param([CONTAINED, EMAIL], [EMAIL], id="fully-contained"),
    pytest.param([PARTIAL, EMAIL], [core.SensitiveDataMatch("SENSITIVE", 2, 10, "[SENSITIVE]")], id="partial"),
    pytest.param([ADJACENT, EMAIL], [EMAIL, ADJACENT], id="adjacent"),
    pytest.param([CHAIN, PARTIAL, EMAIL], [core.SensitiveDataMatch("SENSITIVE", 2, 13, "[SENSITIVE]")], id="chained"),
])
def test_overlap_resolution(matches, expected):
    assert core.resolve_overlapping_matches(matches) == expected


def test_block_takes_precedence_over_redact():
    text = "Contact qa@example.test; password=SyntheticOnly"
    for guardrail in (core.apply_input_guardrail, core.apply_output_guardrail):
        result = guardrail(text)
        assert result == core.GuardrailResult("BLOCK", "", ["EMAIL", "PASSWORD"], "Block type detected")
        assert "qa@example.test" not in repr(result)
        assert "SyntheticOnly" not in repr(result)


@pytest.mark.parametrize("policy", [{}, {"UNKNOWN": "ALLOW"}, {"UNKNOWN": "redact"}])
def test_missing_or_invalid_policy_blocks_detected_type(policy):
    match = core.SensitiveDataMatch("UNKNOWN", 0, 7, "[UNKNOWN]")
    with patch.object(core, "detect_sensitive_data", return_value=[match]):
        result = core.apply_security_guardrail("fixture", policy)
    assert result == core.GuardrailResult("BLOCK", "", ["UNKNOWN"], "Block type detected")


@pytest.fixture
def client():
    return Mock(spec=["chat"])


def test_input_block_prevents_model_invocation(client):
    result = workflow.secure_generate_response(client, "password=FixtureOnly")
    assert result == workflow.SecureLLMResult("INPUT_BLOCKED", workflow.INPUT_REJECTION, False)
    client.chat.completions.create.assert_not_called()


def test_sdk_receives_only_sanitized_input_and_output_is_redacted(client, monkeypatch):
    monkeypatch.setenv("OPENAI_MODEL", "fixture-model")
    create = client.chat.completions.create
    create.return_value.choices = [Mock(message=Mock(content="Reply to output@example.test."))]
    result = workflow.secure_generate_response(client, "Contact input@example.test.")
    create.assert_called_once_with(
        model="fixture-model",
        messages=[
            {"role": "system", "content": workflow.SYSTEM_PROMPT},
            {"role": "user", "content": "Contact [EMAIL]."},
        ],
    )
    assert result == workflow.SecureLLMResult("OK", "Reply to [EMAIL].", True)


def test_output_block_returns_generic_rejection(client):
    create = client.chat.completions.create
    create.return_value.choices = [Mock(message=Mock(content="password=FixtureOnly"))]
    result = workflow.secure_generate_response(client, "Review Kafka lag.")
    assert result == workflow.SecureLLMResult("OUTPUT_BLOCKED", workflow.OUTPUT_REJECTION, True)
    create.assert_called_once()


def test_sdk_failure_returns_no_exception_details(client, caplog, capsys):
    create = client.chat.completions.create
    create.side_effect = RuntimeError("password=FixtureOnly")
    result = workflow.secure_generate_response(client, "Review Kafka lag.")
    assert result == workflow.SecureLLMResult("ERROR", workflow.SAFE_FAILURE, True)
    create.assert_called_once()
    assert not caplog.records
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("stage", ["input", "output"])
@pytest.mark.parametrize("failure", ["unexpected action", "exception"])
def test_guardrail_failure_is_closed(client, stage, failure):
    create = client.chat.completions.create
    create.return_value.choices = [Mock(message=Mock(content="Review complete."))]
    with patch.object(workflow, f"apply_{stage}_guardrail") as guardrail:
        if failure == "exception":
            guardrail.side_effect = ValueError("password=FixtureOnly")
        else:
            guardrail.return_value = core.GuardrailResult("BAD", "password=FixtureOnly", [], "")
        result = workflow.secure_generate_response(client, "Review Kafka lag.")

    invoked = stage == "output"
    assert result == workflow.SecureLLMResult("ERROR", workflow.SAFE_FAILURE, invoked)
    assert create.call_count == int(invoked)
