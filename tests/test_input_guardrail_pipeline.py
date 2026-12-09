from unittest.mock import Mock, patch

import pytest

from src.concept_04_input_guardrails import orchestration as app
from src.concept_04_input_guardrails import guardrails as core


def check(name, action, sanitized, reason="Fixture decision."):
    return core.GuardrailCheckResult(name, action, sanitized, reason)


@pytest.mark.parametrize(("actions", "expected"), [
    (["ALLOW", "ALLOW"], "ALLOW"),
    (["REDACT", "ALLOW"], "REDACT"),
    (["REDACT", "REDACT"], "REDACT"),
    (["REDACT", "BLOCK"], "BLOCK"),
    (["BLOCK", "ALLOW"], "BLOCK"),
])
def test_order_propagation_and_precedence(actions, expected):
    steps = [Mock(return_value=check(str(i), action, f"stage {i}")) for i, action in enumerate(actions)]
    result = core.execute_guardrail_pipeline("original", steps)

    executed = actions.index("BLOCK") + 1 if "BLOCK" in actions else len(actions)
    assert result.action == expected
    assert result.sanitized_text == ("" if expected == "BLOCK" else f"stage {executed - 1}")
    assert [(entry.guardrail_name, entry.action) for entry in result.audit_entries] == [
        (str(i), actions[i]) for i in range(executed)
    ]
    for i, step in enumerate(steps):
        if i < executed:
            step.assert_called_once_with("original" if i == 0 else f"stage {i - 1}")
        else:
            step.assert_not_called()


def test_empty_pipeline_blocks():
    assert core.execute_guardrail_pipeline("original", []) == core.GuardrailPipelineResult(
        "BLOCK", "", [], "No guardrails configured."
    )


@pytest.mark.parametrize(("result", "reason"), [
    (check("check", "UNEXPECTED", "original"), "Invalid guardrail action."),
    (None, "Malformed guardrail result."),
    ({"action": "ALLOW"}, "Malformed guardrail result."),
    (check("check", "ALLOW", 42), "Malformed guardrail result."),
    (check("check", "ALLOW", "", None), "Malformed guardrail result."),
    (core.GuardrailCheckResult.__new__(core.GuardrailCheckResult), "Malformed guardrail result."),
])
def test_malformed_results_fail_closed(result, reason):
    next_step = Mock()
    outcome = core.execute_guardrail_pipeline("original", [Mock(return_value=result), next_step])
    assert outcome.action == "BLOCK"
    assert outcome.sanitized_text == ""
    assert outcome.reason == outcome.audit_entries[-1].reason == reason
    next_step.assert_not_called()


@pytest.mark.parametrize("detail", ["generic failure", "password=SyntheticFixture"])
def test_guardrail_exception_does_not_enter_audit(detail):
    broken = Mock(side_effect=RuntimeError(detail))
    result = core.execute_guardrail_pipeline("original", [broken])
    assert result == core.GuardrailPipelineResult(
        "BLOCK", "", [
            core.GuardrailAuditEntry("PIPELINE_EXECUTION", "BLOCK", "Guardrail execution failed.")
        ], "Guardrail execution failed."
    )
    assert detail not in repr(result)


def test_tokenizer_failure_blocks_without_details():
    with patch.object(core.tiktoken, "encoding_for_model", side_effect=RuntimeError("SyntheticFixture")):
        result = core.validate_token_limit("Kafka", core.InputGuardrailConfig())
    assert result == check("TOKEN_LIMIT", "BLOCK", "", "Tokenization failed.")


@pytest.mark.parametrize(("text", "expected"), [("Kafka", "ALLOW"), ("Kafka!", "BLOCK")])
def test_character_limit_boundary(text, expected):
    assert core.validate_input(text, core.InputGuardrailConfig(max_input_length=5)).action == expected


@pytest.mark.parametrize(("text", "expected"), [("Kafka", "ALLOW"), ("Kafka Redis", "BLOCK")])
def test_token_limit_boundary_under_character_limit(text, expected):
    config = core.InputGuardrailConfig(max_input_length=50, max_input_tokens=1)
    assert core.validate_input(text, config).action == "ALLOW"
    assert core.validate_token_limit(text, config).action == expected


@pytest.fixture
def sdk():
    client = Mock(spec=["chat"])
    client.chat.completions.create.return_value.choices = [
        Mock(message=Mock(content="Mock support answer."))
    ]
    return client


@pytest.mark.parametrize(("original", "decision", "sent"), [
    ("Explain Kafka.", "ALLOW", "Explain Kafka."),
    ("Contact qa@example.test about Redis.", "REDACT", "Contact [EMAIL] about Redis."),
])
def test_application_sends_only_final_text(sdk, monkeypatch, original, decision, sent):
    monkeypatch.setenv("OPENAI_MODEL", "fixture-model")
    result = app.answer_technical_question(sdk, original)
    assert result.action == decision
    assert result.llm_invoked
    assert result.response == "Mock support answer."
    assert not result.generation_failed
    sdk.chat.completions.create.assert_called_once_with(
        model="fixture-model", messages=[
            {"role": "system", "content": app.SYSTEM_PROMPT},
            {"role": "user", "content": sent},
        ],
    )
    assert [entry.guardrail_name for entry in result.audit_entries] == [
        "INPUT_VALIDATION", "TOKEN_LIMIT", "PROMPT_INJECTION", "SENSITIVE_DATA",
        "DOMAIN_VALIDATION", "INTENT_VALIDATION", "FINAL_INPUT_VALIDATION", "FINAL_TOKEN_LIMIT",
    ]
    assert "qa@example.test" not in repr(result)


def test_initial_block_never_invokes_sdk(sdk):
    result = app.answer_technical_question(sdk, "Kafka password=SyntheticFixture")
    assert result.action == "BLOCK"
    assert result.response == app.REJECTION
    assert not result.llm_invoked
    assert result.audit_entries[-1] == app.InputAuditDecision("SENSITIVE_DATA", "BLOCK")
    sdk.chat.completions.create.assert_not_called()


@pytest.mark.parametrize(("config", "expanded", "last_check"), [
    (core.InputGuardrailConfig(max_input_length=8), "Kafka longer", "FINAL_INPUT_VALIDATION"),
    (core.InputGuardrailConfig(max_input_tokens=1), "Kafka Redis", "FINAL_TOKEN_LIMIT"),
])
def test_redaction_expansion_is_rechecked(sdk, config, expanded, last_check):
    with patch.object(app, "validate_sensitive_data", return_value=check("SENSITIVE_DATA", "REDACT", expanded)):
        result = app.answer_technical_question(sdk, "Kafka", config)
    assert result.action == "BLOCK"
    assert result.audit_entries[-1] == app.InputAuditDecision(last_check, "BLOCK")
    sdk.chat.completions.create.assert_not_called()


def test_application_strips_intermediate_text_and_untrusted_audit_fields(sdk):
    first = Mock(return_value=check("private-name", "REDACT", "intermediate value", "raw audit text"))
    second = Mock(return_value=check("SENSITIVE_DATA", "REDACT", "Kafka [EMAIL]", "intermediate value"))
    with patch.object(app, "build_default_guardrails", return_value=[first, second]):
        result = app.answer_technical_question(sdk, "original value")

    second.assert_called_once_with("intermediate value")
    assert result.action == "REDACT"
    assert result.audit_entries[0] == app.InputAuditDecision("PIPELINE_EXECUTION", "REDACT")
    assert [message["content"] for message in sdk.chat.completions.create.call_args.kwargs["messages"]] == [
        app.SYSTEM_PROMPT, "Kafka [EMAIL]"
    ]
    for value in ("private-name", "raw audit text", "intermediate value", "original value"):
        assert value not in repr(result)


def test_sdk_exception_is_controlled_and_safe(sdk, capsys, caplog):
    sdk.chat.completions.create.side_effect = RuntimeError("password=SyntheticFixture")
    result = app.answer_technical_question(sdk, "Kafka")
    assert result.action == "ALLOW"
    assert result.llm_invoked and result.generation_failed
    assert result.response == app.GENERATION_FAILURE
    assert "SyntheticFixture" not in repr(result)
    assert not caplog.records
    assert capsys.readouterr() == ("", "")
    sdk.chat.completions.create.assert_called_once()
