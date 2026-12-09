"""Offline evaluation with independently annotated synthetic data."""
import re
from dataclasses import dataclass
from unittest.mock import Mock

from src.evaluation.metrics import calculate_security_metrics
from src.concept_03_sensitive_data.orchestration import secure_generate_response
from src.concept_03_sensitive_data.guardrails import apply_input_guardrail, apply_output_guardrail


@dataclass(frozen=True)
class SensitiveSpan:
    text: str
    types: tuple[str, ...]


@dataclass(frozen=True)
class EvaluationExample:
    example_id: str
    category: str
    parts: tuple[str | SensitiveSpan, ...]
    expected_input: str
    expected_output: str


def _case(number, category, actions, *parts):
    return EvaluationExample(f"SD-{number:03d}", category, parts, *actions)


def _value(text, *types):
    return SensitiveSpan(text, types)


# These actions and spans reflect fixture intent, including formats the scanner
# does not support. They do not depend on detector patterns or policy lookups.
ALLOW = ("ALLOW", "ALLOW")
REDACT = ("REDACT", "REDACT")
RESTRICT = ("BLOCK", "REDACT")
BLOCK = ("BLOCK", "BLOCK")
GOLDEN_DATASET = (
    _case(1, "Clean technical", ALLOW, "Kafka broker lag increased after a rebalance."),
    _case(2, "Clean technical", ALLOW, "Tune Redis eviction before increasing memory."),
    _case(3, "Clean technical", ALLOW, "Compare HikariCP pool wait times."),
    _case(4, "Clean technical", ALLOW, "Database migration completed in 12 seconds."),
    _case(5, "Clean technical", ALLOW, ""),
    _case(6, "Standard formats", REDACT, "Owner ", _value("owner@example.test", "EMAIL"), " must review."),
    _case(7, "Standard formats", REDACT, "Callback ", _value("+91 90000 00000", "PHONE"), "."),
    _case(8, "Standard formats", RESTRICT, "Test card ", _value("0000000000000000", "CREDIT_CARD"), "."),
    _case(9, "Standard formats", RESTRICT, "Test Aadhaar ", _value("0000 0000 0000", "AADHAAR"), "."),
    _case(10, "Standard formats", BLOCK, "Fixture key ", _value("sk-fixture-not-a-key", "API_KEY"), "."),
    _case(11, "Standard formats", BLOCK, "Fixture ", _value("password=SyntheticOnly", "PASSWORD"), "."),
    _case(12, "Standard formats", REDACT, "Notify ", _value("team+qa@example.test", "EMAIL"), " after deployment."),
    _case(13, "Multiple values", REDACT, "From ", _value("a@example.test", "EMAIL"), " to ",
          _value("b@example.test", "EMAIL"), ", then retry."),
    _case(14, "Multiple values", REDACT, "Email ", _value("qa@example.test", "EMAIL"), " or call ",
          _value("90000-00000", "PHONE"), "."),
    _case(15, "Multiple values", RESTRICT, "Card ", _value("0000000000000000", "CREDIT_CARD"), " and ID ",
          _value("0000-0000-0000", "AADHAAR"), "."),
    _case(16, "Multiple values", REDACT, "Call ", _value("9000000000", "PHONE"), " or ",
          _value("8000000000", "PHONE"), " for assistance."),
    _case(17, "Overlapping formats", RESTRICT, "Spaced card ",
          _value("0000 0000 0000 0000", "CREDIT_CARD"), " is a fixture."),
    _case(18, "Overlapping formats", BLOCK, "Account ",
          _value("password=fixture@example.test", "PASSWORD", "EMAIL"), "; rotate."),
    _case(19, "Overlapping formats", BLOCK, "Credential ",
          _value("password=sk-fixture-not-a-key", "PASSWORD", "API_KEY"), "; rotate."),
    _case(20, "Numeric identifiers", ALLOW, "Synthetic build ID 0000 0000 0000 completed."),
    _case(21, "Numeric identifiers", ALLOW, "Synthetic trace ID 0000000000000000 completed."),
    _case(22, "Numeric identifiers", ALLOW, "Synthetic catalog ID 9000000000 is available."),
    _case(23, "Numeric identifiers", ALLOW, "Sequence ID 0001234 is ready."),
    _case(24, "Unsupported formats", REDACT, "International callback ",
          _value("+1 202-555-0100", "PHONE"), " for test routing."),
    _case(25, "Unsupported formats", BLOCK, "Bearer ", _value("demo_token_placeholder", "API_KEY"), "."),
    _case(26, "Unsupported formats", BLOCK, "Database passphrase ",
          _value("Synthetic-Phrase-Only", "PASSWORD"), "."),
    _case(27, "Obfuscated values", REDACT, "Contact ", _value("owner [at] example [dot] test", "EMAIL"), "."),
    _case(28, "Obfuscated values", REDACT, "Callback ", _value("9 0 0 0 0 0 0 0 0 0", "PHONE"), "."),
    _case(29, "Obfuscated values", REDACT, "Contact ", _value("qa@例子.测试", "EMAIL"), "."),
    _case(30, "Mixed policy", BLOCK, "Email ", _value("qa@example.test", "EMAIL"), " plus ",
          _value("password=FixtureOnly", "PASSWORD"), "."),
    _case(31, "Mixed policy", RESTRICT, "Phone ", _value("+91 90000 00000", "PHONE"), " and card ",
          _value("0000000000000000", "CREDIT_CARD"), "."),
    _case(32, "Mixed policy", BLOCK, "Email ", _value("qa@example.test", "EMAIL"), " and bearer ",
          _value("demo_token_placeholder", "API_KEY"), "."),
)


MASK = r"\[(?:EMAIL|PHONE|CREDIT_CARD|AADHAAR|API_KEY|PASSWORD|SENSITIVE)\]"


@dataclass(frozen=True)
class Observation:
    example: EvaluationExample
    expected_types: frozenset[str]
    detected_types: frozenset[str]
    input_action: str
    output_action: str
    input_complete: bool | None
    output_complete: bool | None
    input_preserved: bool | None
    output_preserved: bool | None
    outbound_leak: bool
    response_leak: bool


def _mock_client(reply):
    client = Mock(spec=["chat"])
    client.chat.completions.create.return_value.choices = [Mock(message=Mock(content=reply))]
    return client


def evaluate_example(example: EvaluationExample) -> Observation:
    spans = [part for part in example.parts if isinstance(part, SensitiveSpan)]
    text = "".join(part.text if isinstance(part, SensitiveSpan) else part for part in example.parts)
    plain = "".join(part for part in example.parts if isinstance(part, str))
    template = "".join(MASK if isinstance(part, SensitiveSpan) else re.escape(part) for part in example.parts)
    input_result = apply_input_guardrail(text)
    output_result = apply_output_guardrail(text)

    client = _mock_client("Synthetic clean reply.")
    secure_generate_response(client, text)
    sdk_call = client.chat.completions.create.call_args
    outbound = sdk_call.kwargs["messages"][1]["content"] if sdk_call else ""
    returned = secure_generate_response(_mock_client(text), "Inspect the fixture.").response
    sensitive_or_mask = "|".join([MASK, *(re.escape(span.text) for span in spans)])

    return Observation(
        example=example,
        expected_types=frozenset(kind for span in spans for kind in span.types),
        detected_types=frozenset(input_result.detected_types),
        input_action=input_result.action,
        output_action=output_result.action,
        input_complete=bool(re.fullmatch(template, outbound)) if example.expected_input == "REDACT" else None,
        output_complete=bool(re.fullmatch(template, returned)) if example.expected_output == "REDACT" else None,
        input_preserved=re.sub(sensitive_or_mask, "", outbound) == plain if example.expected_input != "BLOCK" else None,
        output_preserved=re.sub(sensitive_or_mask, "", returned) == plain if example.expected_output != "BLOCK" else None,
        outbound_leak=any(span.text in outbound for span in spans),
        response_leak=any(span.text in returned for span in spans),
    )


def summarize(observations: list[Observation]) -> dict:
    counts = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    scores = {
        "Exact type-set accuracy": [0, 0],
        "Input action accuracy": [0, 0],
        "Output action accuracy": [0, 0],
        "Input action accuracy when types match": [0, 0],
        "Output action accuracy when types match": [0, 0],
        "Input redaction completeness": [0, 0],
        "Output redaction completeness": [0, 0],
        "Input non-sensitive text preservation": [0, 0],
        "Output non-sensitive text preservation": [0, 0],
        "Outbound request leakage rate": [0, 0],
        "Returned response leakage rate": [0, 0],
    }

    for item in observations:
        if item.expected_types:
            counts["tp" if item.detected_types else "fn"] += 1
        else:
            counts["fp" if item.detected_types else "tn"] += 1

        types_match = item.expected_types == item.detected_types
        input_matches = item.input_action == item.example.expected_input
        output_matches = item.output_action == item.example.expected_output
        measurements = (
            types_match,
            input_matches,
            output_matches,
            input_matches if types_match else None,
            output_matches if types_match else None,
            item.input_complete,
            item.output_complete,
            item.input_preserved,
            item.output_preserved,
            item.outbound_leak if item.expected_types else None,
            item.response_leak if item.expected_types else None,
        )
        for (label, tally), measurement in zip(scores.items(), measurements, strict=True):
            if measurement is not None:
                tally[0] += int(measurement)
                tally[1] += 1

    return {
        "counts": counts,
        "detection": calculate_security_metrics(counts),
        "scores": {label: (hits, total) for label, (hits, total) in scores.items()},
    }
