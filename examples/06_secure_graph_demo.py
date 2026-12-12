"""Compare graph traversal strategies using node IDs and paths only."""

from src.concept_06_secure_rag.evaluation import (
    GRAPH_STRATEGIES, graph_scenarios, observe_graph,
)


def main():
    cases = {case.scenario_id: case for case in graph_scenarios()}
    selected = (
        *(f"GR-01-D{depth}" for depth in range(4)),
        "GR-02-D2", "GR-03-D2", "GR-04-D2", "GR-05-D2", "GR-07-D2", "GR-10-D0",
        "GR-11-D2", "GR-12-D2", "GR-ALT-D3",
    )
    for key in selected:
        case = cases[key]
        print(f"\n{key} | {case.user_id or 'invalid identity'} | start={case.start_node_id} "
              f"| max_depth={case.max_depth} | start_authorized={case.expected_start_authorized}")
        for strategy in GRAPH_STRATEGIES:
            observed = observe_graph(strategy, case)
            print(f"  {strategy}")
            if not observed.returned:
                print("    No nodes returned.")
            for result in observed.returned:
                marker = "" if observed.path_valid(result) else " [not a valid authorized path]"
                print(f"    {result.node.node_id} | {result.depth} | {' -> '.join(result.path)}{marker}")
        if key == "GR-ALT-D3":
            print("  Expected authorized shortest path to D:", " -> ".join(case.expected_paths["D"]))


if __name__ == "__main__":
    main()
