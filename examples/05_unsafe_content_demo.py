"""Offline examples. Escaping is demonstrated for an HTML text node only."""

from html import escape

from src.concept_05_output_guardrails.guardrails import HTML, PLAIN_TEXT, validate_unsafe_content


def main():
    script = "<script>/* demo */</script>"
    examples = [
        ("Clean response", "Kafka partitions distribute records.", HTML, False),
        ("Script element", script, HTML, False),
        ("Mixed case", "<ScRiPt></sCrIpT>", HTML, False),
        ("Inline handler", '<img onload="void(0)">', HTML, False),
        ("JavaScript URL", '<a href="javascript:void(0)">Demo</a>', HTML, False),
        ("Iframe", "<iframe></iframe>", HTML, False),
        ("Entity encoded", escape(script), HTML, False),
        ("Nested entities", escape(escape(script)), HTML, False),
        ("JSON Unicode escapes", r'{"answer":"\u003cscript\u003e"}', HTML, True),
        ("JSON recommendation", '{"recommendations":[{"note":"<iframe>"}]}', HTML, True),
        ("Benign HTML discussion", "The <div> element groups related content.", HTML, False),
        ("Literal script-tag discussion in HTML", "The <script> tag loads code.", HTML, False),
        ("Same discussion in a text-only destination", "The <script> tag loads code.", PLAIN_TEXT, False),
        ("Unknown destination", "Kafka partitions distribute records.", "UNKNOWN", False),
    ]
    for name, text, destination, structured in examples:
        result = validate_unsafe_content(
            text, destination=destination, require_structured_output=structured
        )
        print(f"{name} | {result.action} | {result.reason}")

    # For an HTML text node, escape the untrusted text before inserting it.
    # URL, JavaScript, and other contexts require their own handling.
    print("Text-node escaping example:", "<p>" + escape("The <script> tag loads code.") + "</p>")


if __name__ == "__main__":
    main()
