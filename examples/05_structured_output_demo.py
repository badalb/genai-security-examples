import json

from src.concept_05_output_guardrails.guardrails import validate_structured_output


def main():
    response = {
        "answer": "Check Kafka consumer lag before scaling.",
        "category": "TROUBLESHOOTING",
        "confidence": 0.75,
        "recommendations": ["Compare lag across partitions."],
    }
    valid = json.dumps(response)
    examples = [
        ("Valid response", valid),
        ("Empty recommendations", json.dumps(response | {"recommendations": []})),
        ("Blank answer", json.dumps(response | {"answer": "  "})),
        ("Unsupported category", json.dumps(response | {"category": "OTHER"})),
        ("Duplicate key", valid[:-1] + ', "confidence": 1}'),
        ("Non-standard number", valid.replace("0.75", "NaN")),
        ("Overflowing confidence", valid.replace("0.75", "1e309")),
        ("Markdown wrapper", "```json\n" + valid + "\n```"),
    ]
    for label, text in examples:
        result = validate_structured_output(text)
        print(f"{label} | {result.action} | {result.reason}")


if __name__ == "__main__":
    main()
