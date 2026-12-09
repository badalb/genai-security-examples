from src.concept_03_sensitive_data.evaluation import GOLDEN_DATASET, evaluate_example, summarize


def print_summary(label, observations):
    summary = summarize(observations)
    print(f"\n{label} ({len(observations)} scenarios)")
    print("  " + " ".join(f"{key.upper()}={count}" for key, count in summary["counts"].items()))
    for name, score in summary["detection"].items():
        print(f"  Detection {name.replace('_', ' ')}: {score:.2%}")
    for name, (hits, total) in summary["scores"].items():
        display = f"{hits / total:.2%} ({hits}/{total})" if total else "N/A (0 eligible)"
        print(f"  {name}: {display}")


def main():
    observations = [evaluate_example(example) for example in GOLDEN_DATASET]
    groups = {}
    for observation in observations:
        groups.setdefault(observation.example.category, []).append(observation)

    print_summary("Overall", observations)
    for category, items in groups.items():
        print_summary(category, items)

    print("\nDetection and policy discrepancies (fixture IDs and labels only)")
    for item in observations:
        example = item.example
        if (item.expected_types != item.detected_types
                or item.input_action != example.expected_input
                or item.output_action != example.expected_output):
            expected = ", ".join(sorted(item.expected_types)) or "none"
            detected = ", ".join(sorted(item.detected_types)) or "none"
            print(
                f"  {example.example_id} | types expected={expected}; detected={detected} | "
                f"input {example.expected_input}->{item.input_action} | "
                f"output {example.expected_output}->{item.output_action}"
            )


if __name__ == "__main__":
    main()
