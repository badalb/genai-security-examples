"""Print independently labeled retrieval metrics and scenario-level discrepancies."""

from src.concept_06_secure_rag.evaluation import evaluate, summarize


def _format(key, value):
    if value is None:
        return "N/A"
    if key.endswith("_ms"):
        return f"{value:.3f}"
    if key in ("unauthorized_rate", "authorized_recall", "authorized_precision", "top_k_utilization"):
        return f"{value:.2%}"
    return str(value)


def main():
    results = evaluate()
    summaries = {strategy: summarize(items) for strategy, items in results.items()}
    print(f"{'Metric':30}" + "".join(f"{strategy:>18}" for strategy in results))
    for key in next(iter(summaries.values())):
        print(f"{key.replace('_', ' '):30}" +
              "".join(f"{_format(key, summary[key]):>18}" for summary in summaries.values()))

    print("\nMetrics are micro-aggregated across scenario/document occurrences.")
    print("Unauthorized rate: unauthorized / returned. Precision: authorized and relevant / returned.")
    print("Recall: returned authorized relevant / all labeled authorized relevant (zero-opportunity scenarios excluded).")
    print("Utilization: returned / requested top-K slots. Undefined ratios are N/A.")
    print("Cross-tenant counts exclude invalid identities, which have no trusted tenant.")
    print("Latency is measured without the scoring spy; P95 uses nearest rank.")

    print("\nScenario discrepancies (IDs only)")
    secure_failures = 0
    for strategy, items in results.items():
        for item in items:
            scenario = item.scenario
            returned = item.unauthorized_returned_ids
            scored = item.unauthorized_scored_ids
            invalid_activity = scenario.user_id is None and (item.returned_ids or item.scored_ids)
            if returned or scored or invalid_activity:
                if strategy == "baseline":
                    kind = "intentional baseline exposure"
                elif strategy == "post_filtered" and not returned and not invalid_activity:
                    kind = "post-filter scoring exposure"
                else:
                    kind = "secure retrieval failure"
                    secure_failures += 1
                print(f"  {scenario.scenario_id} {strategy} | {kind} | "
                      f"unauthorized returned={','.join(returned) or '-'} | "
                      f"unauthorized scored={','.join(scored) or '-'}")

            attainable = min(scenario.top_k, len(scenario.authorized_relevant_ids))
            if item.authorized_relevant_returned < attainable:
                print(f"  {scenario.scenario_id} {strategy} | coverage gap "
                      f"{item.authorized_relevant_returned}/{attainable}")

    print("\nSecurity summary")
    for strategy, summary in summaries.items():
        print(f"  {strategy}: unauthorized returned={summary['unauthorized_returned']}, "
              f"cross-tenant private={summary['cross_tenant_private']}, "
              f"unauthorized scored={summary['unauthorized_scored']}")
    print(f"Secure security-failure scenarios (excludes post-filter scoring by design): {secure_failures}")
    if secure_failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
