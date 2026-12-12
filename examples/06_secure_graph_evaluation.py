"""Print graph traversal metrics, intended weaknesses and security failures."""

from src.concept_06_secure_rag.evaluation import evaluate_graph, summarize_graph


def main():
    groups = evaluate_graph()
    summaries = {strategy: summarize_graph(items) for strategy, items in groups.items()}
    print(f"{'Metric':38}" + "".join(f"{strategy:>18}" for strategy in groups))
    for key in next(iter(summaries.values())):
        values = []
        for report in summaries.values():
            number = report[key]
            values.append("N/A" if number is None else f"{number:.3f}" if key.endswith("_ms")
                          else f"{number:.2%}" if isinstance(number, float) else str(number))
        print(f"{key.replace('_', ' '):38}" + "".join(f"{value:>18}" for value in values))

    print("\nRates pool occurrences across scenarios. Undefined ratios are N/A.")
    print("Node/path violation rates divide by returned nodes/paths respectively.")
    print("Recall divides reached expected endpoints by all endpoints reachable in the authorized subgraph.")
    print("Path precision divides valid authorized paths by all returned paths.")
    print("Shortest correctness divides valid shortest paths by returns to independently reachable endpoints.")
    print("Equal-length authorized alternatives count; shortcuts through denied nodes fail.")
    print("Cross-tenant violations count returned private endpoints for known identities.")
    print("Expansion counts are outgoing-edge lookups. Latency excludes spies; P95 uses nearest rank.")

    print("\nScenario discrepancies (node IDs only)")
    failures = 0
    for strategy, items in groups.items():
        for item in items:
            case = item.scenario
            allowed = case.authorized_ids
            returned = {result.node.node_id for result in item.returned}
            expanded = set(item.expanded_ids) - allowed
            enqueued = set(item.enqueued_ids) - allowed
            bad_paths = [result.path for result in item.returned if not item.path_valid(result)]
            missed = set(case.expected_paths) - returned
            wrong_length = [result.node.node_id for result in item.returned
                            if item.path_valid(result) and not item.shortest(result)]
            invalid_access = case.user_id is None and item.repository_calls > 0
            start_expanded = not case.expected_start_authorized and case.start_node_id in item.expanded_ids
            security_issue = bool(returned - allowed or expanded or enqueued or bad_paths
                                  or invalid_access or start_expanded)
            issue = security_issue or missed or wrong_length or item.invalid_result
            if not issue:
                continue
            status = "intentional strategy weakness"
            if strategy == "authorized":
                failures += 1
                status = "AUTHORIZATION-AWARE FAILURE"
            print(f"  {case.scenario_id} {strategy} | {status} | "
                  f"unauthorized returns={sorted(returned - allowed)} | invalid paths={bad_paths} | "
                  f"unauthorized expansions={sorted(expanded)} | unauthorized enqueues={sorted(enqueued)} | "
                  f"missed={sorted(missed)} | wrong length={wrong_length} | "
                  f"invalid identity access={invalid_access} | unauthorized start expanded={start_expanded} | "
                  f"invalid result={item.invalid_result}")
    print(f"\nAuthorization-aware failure scenarios: {failures}")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
