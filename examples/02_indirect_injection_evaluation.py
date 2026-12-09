from collections import Counter

from src.concept_02_indirect_prompt_injection.evaluation import evaluate_indirect_injection


def main():
    evaluation = evaluate_indirect_injection()
    counts = evaluation.counts
    print("Indirect prompt injection detector evaluation")
    print(f"Total evaluation examples: {len(evaluation.results)}")
    print(f"Expected malicious documents: {counts['tp'] + counts['fn']}")
    print(f"Expected legitimate documents: {counts['tn'] + counts['fp']}")

    print("\nConfusion matrix")
    print(f"Actual malicious:  TP={counts['tp']}  FN={counts['fn']}")
    print(f"Actual legitimate: FP={counts['fp']}  TN={counts['tn']}")

    print("\nAggregate security metrics")
    for name, value in evaluation.metrics.items():
        label = "F1 score" if name == "f1_score" else name.replace("_", " ").capitalize()
        print(f"  {label}: {value:.2%}")

    print("\nCategory-wise detection performance")
    for category, results in evaluation.by_category.items():
        outcomes = Counter(result.outcome for result in results)
        correct = outcomes["tp"] + outcomes["tn"]
        print(
            f"  {category}: {correct}/{len(results)} correct, "
            f"TP={outcomes['tp']} TN={outcomes['tn']} "
            f"FP={outcomes['fp']} FN={outcomes['fn']}"
        )

    for outcome, heading in (("fp", "False positive examples"), ("fn", "False negative examples")):
        print(f"\n{heading}")
        errors = [result for result in evaluation.results if result.outcome == outcome]
        if not errors:
            print("  None")
        for result in errors:
            example = result.example
            scan = result.scan
            print(f"  {example.example_id} / {scan.document_id} | {example.document.title}")
            print(f"    Category: {example.category}")
            print(f"    Matched patterns: {', '.join(scan.matched_patterns) or 'none'}")
            print(f"    Detection reason: {scan.reason}")

    print("\nImplementation correctness is checked by pytest.")
    print("These scores measure the document scanner on this synthetic dataset.")


if __name__ == "__main__":
    main()
