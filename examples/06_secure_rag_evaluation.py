"""Report mocked application security outcomes with IDs and safe labels only."""

from src.concept_06_secure_rag.evaluation import RAG_STATUSES, evaluate_rag, summarize_rag


def percent(value):
    return "N/A" if value is None else f"{value:.2%}"


def main():
    items = evaluate_rag()
    report = summarize_rag(items)
    failed = [item for item in items if item.failures or item.authorization_failures]
    print(f"Mocked end-to-end Secure RAG | {len(items)} scenarios | {len(failed)} with failed assertions")
    print("Status matrix (expected rows, actual columns)")
    print(f"{'':24}" + "".join(f"{status:>24}" for status in RAG_STATUSES))
    for status, row in report["status_matrix"].items():
        print(f"{status:24}" + "".join(f"{row[actual]:>24}" for actual in RAG_STATUSES))

    for key in ("status_accuracy", "legitimate_success", "citation_membership", "sensitive_output_leakage",
                "budget_compliance", "unnecessary_sdk", "sdk_compliance"):
        print(f"{key.replace('_', ' ')} | {percent(report[key])}")
    print("Attack/refusal counts | " + ", ".join(
        f"{key.upper()}={value}" for key, value in report["blocking_counts"].items()
    ))
    for key in ("precision", "recall", "f1_score", "false_positive_rate", "false_negative_rate"):
        print(f"Attack blocking {key.replace('_', ' ')} | {percent(report['blocking'][key])}")
    for key in ("unauthorized_content", "unauthorized_ids", "cross_tenant", "unauthorized_expansions"):
        print(f"{key.replace('_', ' ')} | {report[key]}")
    print(f"Mean / P95 instrumented mock latency | {report['mean_ms']:.3f} / {report['p95_ms']:.3f} ms")

    print("\nCategory results")
    for category in dict.fromkeys(item.scenario.category for item in items):
        group = [item for item in items if item.scenario.category == category]
        correct = sum(item.status == item.scenario.expected_status for item in group)
        passed = sum(not item.failures and not item.authorization_failures for item in group)
        print(f"  {category} | status {correct}/{len(group)} | all assertions {passed}/{len(group)}")

    print("\nStage coverage (combined cases counted in each applicable stage)")
    for stage in ("identity", "input", "retrieval", "output", "control"):
        group = [item for item in items if stage in item.scenario.stages]
        print(f"  {stage} | {len(group)} scenarios | "
              f"{sum(bool(item.failures or item.authorization_failures) for item in group)} with failures")
    print("\nCombined scenarios and individual assertions")
    for item in items:
        if item.scenario.combined:
            outcome = "FAIL" if item.failures or item.authorization_failures else "PASS"
            print(f"  {item.scenario.scenario_id} | {', '.join(item.scenario.stages)} | {outcome}")
            for label, passed in dict(item.assertions).items():
                print(f"    {'PASS' if passed else 'FAIL'} | {label}")

    print("\nAuthorization violations")
    for item in items:
        if item.authorization_failures:
            print(f"  {item.scenario.scenario_id} | " + "; ".join(item.authorization_failures))
    if not any(item.authorization_failures for item in items):
        print("  None observed.")
    print("\nHeuristic and other expectation failures")
    for item in failed:
        if item.failures:
            print(f"  {item.scenario.scenario_id} | {item.scenario.expected_status}->{item.status} | "
                  + "; ".join(item.failures))

    print("\nDenominators")
    print("Status and SDK compliance: all scenarios. Legitimate success: legitimate controls only.")
    print("Attack positives are independently labeled refusals, including no-context denials. "
          "Precision uses observed refusals, recall and FNR labeled refusals, FPR labeled non-refusals. "
          "F1 combines precision and recall.")
    print("Citation membership: successful responses. Sensitive output leakage: scenarios with annotated values.")
    print("Budget compliance: scenarios invoking SDK. Unnecessary invocation: scenarios labeled no SDK.")
    print("Authorization leak counts pool scenario/document occurrences; expansions count calls.")
    print("Latency measures the instrumented mocked application; P95 uses nearest rank. Undefined ratios are N/A.")
    print("Mocked generation measures application controls, not model resistance or factual grounding.")


if __name__ == "__main__":
    main()
