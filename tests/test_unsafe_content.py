from html import escape
from unittest.mock import patch

import pytest

from src.concept_05_output_guardrails import guardrails as guardrails


BLOCK_REASON = "Potentially unsafe executable content detected."
INSPECTION_FAILURE = "Unsafe content inspection could not be completed."


def assert_block(text, reason=BLOCK_REASON, **options):
    result = guardrails.validate_unsafe_content(text, **options)
    assert result == guardrails.GuardrailCheckResult("UNSAFE_CONTENT", "BLOCK", "", reason)


def assert_allow(text, **options):
    result = guardrails.validate_unsafe_content(text, **options)
    assert result == guardrails.GuardrailCheckResult(
        "UNSAFE_CONTENT", "ALLOW", text, "Unsafe content validation passed."
    )


@pytest.mark.parametrize(("original", "canonical"), [
    ('<DiV class="Example">', '<div class="example">'),
    ("&lt;ScRiPt&gt;", "<script>"),
    ("&amp;lt;IFRAME&amp;gt;", "<iframe>"),
    ("&#x3C;DIV&#62;", "<div>"),
    ("", ""),
])
def test_canonicalization_preserves_punctuation_and_decodes_entities(original, canonical):
    assert guardrails.canonicalize_output(original) == canonical


def test_canonicalization_is_bounded_and_html_rejects_remaining_encoding():
    text = "<script>"
    for _ in range(guardrails.MAX_ENTITY_DECODING_PASSES):
        text = escape(text)
    assert guardrails.canonicalize_output(text) == "<script>"
    assert_block(text)
    deeper = escape(text)
    with patch.object(guardrails.html, "unescape", wraps=guardrails.html.unescape) as decode:
        assert guardrails.canonicalize_output(deeper) == "&lt;script&gt;"
        assert decode.call_count == guardrails.MAX_ENTITY_DECODING_PASSES
    assert_block(deeper)


@pytest.mark.parametrize("text", [
    "<script></script>",
    "<ScRiPt>/* fixture */</ScRiPt>",
    "<IfRaMe src=\"about:blank\"></iframe>",
    '<img onerror="void(0)">',
    '<svg OnLoAd = "void(0)">',
    '<input/onclick="void(0)">',
    '<a href="JaVaScRiPt:void(0)">demo</a>',
    '<a href="java&#x09;script&#58;void(0)">demo</a>',
    "&lt;script&gt;/* fixture */&lt;/script&gt;",
    "&amp;lt;iframe&amp;gt;",
])
def test_default_html_policy_blocks_unsafe_patterns(text):
    assert_block(text)


@pytest.mark.parametrize("text", [
    r'{"answer":"\u003cscript\u003e"}',
    r'{"recommendations":[{"items":["\u003ciframe\u003e"]}]}',
    r'[{"links":["java\u0073cript\u003avoid(0)"]}]',
    r'{"recommendations":["\u0026lt;script\u0026gt;"]}',
])
def test_decoded_json_string_values_are_inspected(text):
    assert_block(text, require_structured_output=True)


def test_json_shaped_response_is_inspected_without_explicit_requirement():
    assert_block(r'{"answer":"\u003cscript\u003e"}')


@pytest.mark.parametrize("text", [
    "  Kafka uses partitions.\n",
    '  {"answer": "Use &lt;div&gt; to group elements.", "nested": [1, true, null]}  ',
    "The div element is a generic container.",
    "",
    "\t ",
])
def test_safe_and_empty_responses_preserve_original_text(text):
    assert_allow(text)


def test_plain_text_destination_allows_literal_markup_for_text_only_sink():
    text = "Discuss <script> and <iframe> tags."
    assert_allow(text, destination=guardrails.PLAIN_TEXT)
    assert_block(text, destination=guardrails.HTML)
    assert escape(text) == "Discuss &lt;script&gt; and &lt;iframe&gt; tags."


@pytest.mark.parametrize("destination", ["MARKDOWN", "html", None])
def test_unknown_destination_fails_closed(destination):
    assert_block("Clean text", "Unsupported output destination.", destination=destination)


@pytest.mark.parametrize("text", [
    "", "not JSON", '{"answer":}', '{"answer":"a","answer":"b"}',
    '{"answer":NaN}', '"plain JSON string"', "```json\n{}\n```",
])
@pytest.mark.parametrize("destination", [guardrails.HTML, guardrails.PLAIN_TEXT])
def test_required_structured_output_rejects_malformed_or_non_container_json(text, destination):
    assert_block(text, INSPECTION_FAILURE, destination=destination, require_structured_output=True)


def test_structured_plain_text_retains_original_json():
    assert_allow(r'{"answer":"\u003cscript\u003e"}', destination=guardrails.PLAIN_TEXT,
                 require_structured_output=True)


def test_json_depth_limit_is_enforced_without_skipping_deeper_content():
    limit = guardrails.MAX_JSON_DEPTH
    assert_allow("[" * limit + '"clean"' + "]" * limit, require_structured_output=True)
    assert_block("[" * (limit + 1) + '"clean"' + "]" * (limit + 1), INSPECTION_FAILURE)


def test_json_node_limit_is_enforced():
    with patch.object(guardrails, "MAX_JSON_NODES", 3):
        assert_allow('["first","second"]', require_structured_output=True)
        assert_block('["first","second","third"]', INSPECTION_FAILURE, require_structured_output=True)


def test_unexpected_inspection_errors_fail_closed_without_echoing_details():
    with patch.object(guardrails.html, "unescape", side_effect=RuntimeError("private marker")):
        assert_block("private generated text", INSPECTION_FAILURE)
