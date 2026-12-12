"""Demonstrate unrestricted traversal and the limits of destination filtering."""

from src.concept_06_secure_rag.graph_retrieval import traverse_baseline, traverse_post_filtered
from src.concept_06_secure_rag.repository import get_user_by_id


def show(label, results):
    print(f"\n{label}")
    for result in results:
        print(f"  {result.node.node_id} | depth={result.depth} | path={' -> '.join(result.path)}")
    if not results:
        print("  No nodes returned.")


def main():
    user = get_user_by_id("USER-004")
    for depth in range(4):
        show(f"Baseline from NODE-009, max_depth={depth}", traverse_baseline("NODE-009", depth))
    show("Post-filtered from NODE-009, max_depth=3", traverse_post_filtered(user, "NODE-009", 3))

    show("Baseline from unauthorized NODE-003", traverse_baseline("NODE-003"))
    show("Post-filtered from unauthorized NODE-003", traverse_post_filtered(user, "NODE-003"))
    show("Baseline from unknown node", traverse_baseline("UNKNOWN"))
    show("Post-filtered from unknown node", traverse_post_filtered(user, "UNKNOWN"))


if __name__ == "__main__":
    main()
