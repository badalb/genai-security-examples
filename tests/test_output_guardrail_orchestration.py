import json
from unittest.mock import Mock

import pytest

from src.concept_05_output_guardrails import orchestration as app
from src.concept_05_output_guardrails.guardrails import PLAIN_TEXT, OutputGuardrailConfig


@pytest.fixture
def sdk():
    return Mock(spec=["chat"])


def reply(sdk, text):
    sdk.chat.completions.create.return_value.choices = [Mock(message=Mock(content=text))]


def test_blocked_input_never_reaches_sdk(sdk):
    result = app.answer_technical_question(sdk, "Kafka password=SyntheticFixture")
    assert result.input_action == "BLOCK"
    assert result.output_action is None
    assert not result.llm_invoked
    sdk.chat.completions.create.assert_not_called()
    assert "SyntheticFixture" not in repr(result)


def test_sanitized_input_and_structured_output_cross_their_boundaries(sdk, monkeypatch):
    monkeypatch.setenv("OPENAI_MODEL", "fixture-model")
    reply(sdk, r'{"answer":"Contact out\u0040example.test","category":"EXPLANATION","confidence":1,"recommendations":[]}')
    result = app.answer_technical_question(
        sdk, "Contact in@example.test about Kafka.",
        output_config=OutputGuardrailConfig(require_structured_output=True),
    )
    sdk.chat.completions.create.assert_called_once_with(
        model="fixture-model", messages=[
            {"role": "system", "content": app.SYSTEM_PROMPT + app.STRUCTURED_INSTRUCTIONS},
            {"role": "user", "content": "Contact [EMAIL] about Kafka."},
        ]
    )
    assert (result.input_action, result.output_action) == ("REDACT", "REDACT")
    assert json.loads(result.response)["answer"] == "Contact [EMAIL]"
    assert "example.test" not in repr(result)


@pytest.mark.parametrize("raw", ["<script></script>", "password=SyntheticFixture", ""])
def test_output_block_exposes_only_fallback(sdk, raw):
    reply(sdk, raw)
    result = app.answer_technical_question(sdk, "Explain Kafka.")
    assert result.output_action == "BLOCK"
    assert result.llm_invoked
    assert result.response == app.OUTPUT_REJECTION
    if raw:
        assert raw not in repr(result)


def test_text_destination_returns_literal_markup_for_text_only_consumer(sdk):
    text = "The <script> tag loads code."
    reply(sdk, text)
    result = app.answer_technical_question(
        sdk, "Explain Kafka.", output_config=OutputGuardrailConfig(destination=PLAIN_TEXT),
    )
    assert (result.output_action, result.response) == ("ALLOW", text)


def test_invalid_destination_never_reaches_sdk(sdk):
    result = app.answer_technical_question(sdk, "Kafka", output_config=OutputGuardrailConfig(destination="UNKNOWN"))
    assert (result.output_action, result.response, result.llm_invoked) == ("BLOCK", app.OUTPUT_REJECTION, False)
    sdk.chat.completions.create.assert_not_called()


def test_llm_failure_does_not_return_or_log_exception_details(sdk, caplog, capsys):
    sdk.chat.completions.create.side_effect = RuntimeError("private generated text")
    result = app.answer_technical_question(sdk, "Explain Kafka.")
    assert result.response == app.GENERATION_FAILURE
    assert result.llm_invoked and result.generation_failed
    assert result.output_action is None
    assert "private generated text" not in repr(result)
    assert not caplog.records
    assert capsys.readouterr() == ("", "")
