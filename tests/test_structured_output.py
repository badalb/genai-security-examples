import json
from unittest.mock import patch

import pytest

from src.concept_05_output_guardrails.guardrails import validate_structured_output


VALID = {
    "answer": "Kafka partitions preserve ordering within a partition.",
    "category": "EXPLANATION",
    "confidence": 0.75,
    "recommendations": ["Check the partition key."],
}


def assert_block(text, reason):
    result = validate_structured_output(text)
    assert (result.guardrail_name, result.action, result.sanitized_text, result.reason) == (
        "STRUCTURED_OUTPUT", "BLOCK", "", reason,
    )


@pytest.mark.parametrize("changes", [
    {},
    {"category": "TROUBLESHOOTING", "confidence": 0},
    {"category": "RECOMMENDATION", "confidence": 1},
    {"recommendations": []},
])
def test_valid_structured_output_preserves_original_text(changes):
    text = " \n" + json.dumps(VALID | changes, indent=2) + "\t\n"
    result = validate_structured_output(text)
    assert (result.guardrail_name, result.action, result.sanitized_text) == (
        "STRUCTURED_OUTPUT", "ALLOW", text,
    )


@pytest.mark.parametrize("text", ["", '{"answer":}', "[] trailing", "  {}{}"])
def test_invalid_or_unparseable_json_blocks(text):
    assert_block(text, "Invalid JSON output.")


def test_parser_recursion_failure_returns_generic_block():
    with patch("src.concept_05_output_guardrails.guardrails.json.loads", side_effect=RecursionError("synthetic private detail")):
        assert_block("synthetic private input", "Invalid JSON output.")


@pytest.mark.parametrize("value", [[], ["answer"], "answer", 42, None, True])
def test_top_level_non_object_blocks(value):
    assert_block(json.dumps(value), "Expected a JSON object.")


@pytest.mark.parametrize("field", VALID)
def test_missing_fields_block(field):
    assert_block(json.dumps({name: value for name, value in VALID.items() if name != field}),
                 "Required output fields missing.")


def test_unexpected_fields_block_without_echoing_field_name():
    assert_block(json.dumps(VALID | {"synthetic-private-field": True}),
                 "Unexpected output fields detected.")


@pytest.mark.parametrize(("changes", "reason"), [
    ({"answer": 42}, "Invalid answer type."),
    ({"category": []}, "Invalid category type."),
    ({"confidence": "0.5"}, "Invalid confidence type."),
    ({"confidence": None}, "Invalid confidence type."),
    ({"confidence": True}, "Invalid confidence type."),
    ({"confidence": False}, "Invalid confidence type."),
    ({"recommendations": "check logs"}, "Invalid recommendations type."),
    ({"recommendations": ["check logs", {}]}, "Invalid recommendation item type."),
    ({"answer": ""}, "Answer must not be empty."),
    ({"answer": " \t\n"}, "Answer must not be empty."),
    ({"category": "PRIVATE_DEMO_CATEGORY"}, "Unsupported output category."),
    ({"category": "explanation"}, "Unsupported output category."),
    ({"recommendations": [""]}, "Recommendation items must not be empty."),
    ({"recommendations": ["check logs", " \t"]}, "Recommendation items must not be empty."),
])
def test_invalid_fields_block(changes, reason):
    assert_block(json.dumps(VALID | changes), reason)


@pytest.mark.parametrize("number", ["-1", "2", "1e309", "-1e309", "1.00000000000000001", "-1e-999"])
def test_confidence_outside_inclusive_range_blocks(number):
    text = json.dumps(VALID).replace("0.75", number)
    assert_block(text, "Confidence must be between 0 and 1.")


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity"])
def test_non_standard_constants_block(number):
    assert_block(json.dumps(VALID).replace("0.75", number), "Invalid JSON output.")


@pytest.mark.parametrize("text", [
    json.dumps(VALID)[:-1] + ', "answer": "synthetic-private-text"}',
    json.dumps(VALID)[:-1] + r', "\u0061nswer": "synthetic-private-text"}',
    '{"nested": {"marker": 1, "marker": 2}}',
])
def test_duplicate_keys_block_including_escaped_and_nested_keys(text):
    assert_block(text, "Invalid JSON output.")


def test_markdown_wrapped_json_blocks():
    assert_block("```json\n" + json.dumps(VALID) + "\n```", "Invalid JSON output.")
