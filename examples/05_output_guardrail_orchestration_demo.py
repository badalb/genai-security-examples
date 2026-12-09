"""Demonstrate both boundaries with synthetic mocked SDK replies."""

from unittest.mock import Mock

from src.concept_05_output_guardrails.orchestration import answer_technical_question
from src.concept_05_output_guardrails.guardrails import PLAIN_TEXT, OutputGuardrailConfig


def main():
    cases = [
        ("Input blocked", "Kafka password=SyntheticFixture", "Unused mock.", OutputGuardrailConfig()),
        ("Structured output redacted", "Contact in@example.test about Kafka.",
         r'{"answer":"Contact out\u0040example.test","category":"EXPLANATION","confidence":1,"recommendations":[]}',
         OutputGuardrailConfig(require_structured_output=True)),
        ("HTML output blocked", "Explain Kafka.", "<script>/* fixture */</script>", OutputGuardrailConfig()),
        ("Literal markup in text", "Explain Kafka.", "The <script> element loads code.",
         OutputGuardrailConfig(destination=PLAIN_TEXT)),
        ("SDK failure", "Explain Kafka.", None, OutputGuardrailConfig()),
    ]
    for name, request, generated, config in cases:
        client = Mock(spec=["chat"])
        create = client.chat.completions.create
        if generated is None:
            create.side_effect = RuntimeError("Synthetic private exception detail.")
        else:
            create.return_value.choices = [Mock(message=Mock(content=generated))]
        result = answer_technical_question(client, request, output_config=config)
        print(f"{name} | input={result.input_action} output={result.output_action or '-'} "
              f"SDK calls={create.call_count} generation_failed={result.generation_failed}")
        print("  Checks:", ", ".join(f"{entry.guardrail_name}={entry.action}" for entry in result.output_audit))


if __name__ == "__main__":
    main()
