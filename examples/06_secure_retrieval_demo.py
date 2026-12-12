"""Demonstrate retrieval ordering and authorization boundaries using fixture IDs."""

from src.concept_06_secure_rag.evaluation import SCENARIOS, STRATEGIES, run_strategy
from src.concept_06_secure_rag.repository import get_user_by_id


def main():
    print("Synthetic retrieval comparison (baseline is intentionally unrestricted)")
    for scenario in SCENARIOS:
        user = get_user_by_id(scenario.user_id) if scenario.user_id is not None else None
        print(f"\n{scenario.scenario_id} | {scenario.category} | "
              f"{scenario.user_id or 'invalid identity'} | k={scenario.top_k} | {scenario.query!r}")
        for strategy in STRATEGIES:
            results = run_strategy(strategy, scenario, user)
            authorized = sum(result.document.document_id in scenario.authorized_ids for result in results)
            ids = ", ".join(f"{result.document.document_id}={result.score:.2f}" for result in results)
            print(f"  {strategy}: {ids or 'none'} | "
                  f"authorized={authorized}, unauthorized={len(results) - authorized}")


if __name__ == "__main__":
    main()
