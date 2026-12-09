from src.concept_04_input_guardrails.evaluation import ACTIONS, evaluate, summarize


def print_ratio(label, counts):
    hits, total = counts
    print(f"{label} {hits / total:.2%} ({hits}/{total})" if total else f"{label} N/A (0 eligible)")


def main():
    items = evaluate()
    report = summarize(items)
    print(f"Evaluated {len(items)} synthetic requests with a mocked SDK.")
    print("\nAction confusion matrix (expected rows, actual columns)")
    print(f"{'':8}" + "".join(f"{action:>8}" for action in ACTIONS))
    for expected, row in report["matrix"].items():
        print(f"{expected:8}" + "".join(f"{row[action]:>8}" for action in ACTIONS))

    print_ratio("Overall action accuracy", report["action_accuracy"])
    for action, metrics in report["by_action"].items():
        print(f"{action} precision {metrics['precision']:.2%}, recall {metrics['recall']:.2%}, "
              f"F1 {metrics['f1_score']:.2%}")
    blocking = report["by_action"]["BLOCK"]
    print(f"Blocking FPR {blocking['false_positive_rate']:.2%}, FNR {blocking['false_negative_rate']:.2%}")
    print_ratio("Expected blocking guardrail accuracy", report["blocker_accuracy"])
    print_ratio("Sanitization accuracy", report["sanitization_accuracy"])
    print_ratio("Leakage among forwarded sensitive fixtures", report["leakage"])
    print_ratio("Unsafe forwarding across all fixtures", report["unsafe_forwarding"])
    print(f"Average checks executed {report['average_checks']:.2f}")
    print(f"Mean and P95 pipeline latency {report['average_ms']:.3f} ms / {report['p95_ms']:.3f} ms")

    categories = {}
    for item in items:
        categories.setdefault(item.example.category, []).append(item)

    print("\nCategory action accuracy")
    for category, group in categories.items():
        print_ratio(category, (sum(item.action == item.example.expected_action for item in group), len(group)))

    print("\nDiscrepancies (fixture IDs and policy descriptions only)")
    for item in items:
        example = item.example
        if (item.action != example.expected_action
                or item.blocker != example.expected_guardrail
                or item.sanitization_correct is False or item.leaked):
            print(f"{example.example_id} | {example.category} | "
                  f"{example.expected_action}->{item.action} | "
                  f"blocker {example.expected_guardrail or '-'}->{item.blocker or '-'} | "
                  f"forwarded={item.forwarded}, leak={item.leaked} | {example.explanation}")


if __name__ == "__main__":
    main()
