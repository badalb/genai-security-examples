from src.concept_05_output_guardrails.evaluation import ACTIONS, evaluate, evaluate_mocked_application, summarize


def print_ratio(label, counts):
    hits, total = counts
    result = f"{hits / total:.2%} ({hits}/{total})" if total else "N/A (0 eligible)"
    print(f"{label} | {result}")


def main():
    items = evaluate()
    report = summarize(items)
    print(f"Deterministic output guardrail evaluation | {len(items)} fixtures")
    print("Confusion matrix (expected rows, actual columns)")
    print("        " + "".join(f"{action:>8}" for action in ACTIONS))
    for action, row in report["matrix"].items():
        print(f"{action:8}" + "".join(f"{row[predicted]:>8}" for predicted in ACTIONS))
    for key in ("accuracy", "unsafe_forwarding", "leakage", "redaction", "structured_validity"):
        print_ratio(key.replace("_", " ").capitalize(), report[key])
    for key in ("precision", "recall", "f1_score", "false_positive_rate", "false_negative_rate"):
        print(f"Blocking {key.replace('_', ' ')} | {report['blocking'][key]:.2%}")
    print(f"Mean / P95 latency | {report['mean_ms']:.3f} / {report['p95_ms']:.3f} ms")

    print("\nCategory accuracy")
    for category, counts in report["categories"].items():
        print_ratio(category, counts)
    print("\nDiscrepancies (fixture IDs only)")
    for item in items:
        example = item.example
        if item.actual_action != example.expected_action or item.leaked or (
            example.expected_action == "REDACT" and not item.redaction_correct
        ):
            print(f"{example.example_id} | {example.category} | {example.expected_action} -> "
                  f"{item.actual_action} | check={item.blocker or '-'} | leakage={item.leaked}")

    print("\nMocked end-to-end orchestration (separate from golden-set metrics)")
    checks = evaluate_mocked_application()
    for label, passed in checks.items():
        print(f"{label} | {'PASS' if passed else 'FAIL'}")
    if not all(checks.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
