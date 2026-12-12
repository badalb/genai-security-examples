"""Summarize synthetic fixtures without displaying document contents."""

from collections import Counter

from src.concept_06_secure_rag.repository import (
    get_all_documents,
    get_all_graph_edges,
    get_all_graph_nodes,
    get_all_users,
)


def main():
    documents = get_all_documents()
    users = get_all_users()
    nodes = get_all_graph_nodes()
    edges = get_all_graph_edges()
    document_ids = {document.document_id for document in documents}
    user_ids = {user.user_id for user in users}
    node_ids = {node.node_id for node in nodes}
    valid = (
        len(document_ids) == len(documents)
        and len(user_ids) == len(users)
        and len(node_ids) == len(nodes)
        and all(node.document_id in document_ids for node in nodes)
        and all({edge.source_node_id, edge.target_node_id} <= node_ids for edge in edges)
    )

    print(f"Documents: {len(documents)}")
    print("By visibility:", ", ".join(
        f"{visibility}={count}"
        for visibility, count in sorted(Counter(doc.visibility for doc in documents).items())
    ))
    print("By tenant:", ", ".join(
        f"{tenant}={count}"
        for tenant, count in sorted(Counter(doc.tenant_id or "NO_TENANT" for doc in documents).items())
    ))
    print(f"Sample users: {len(users)}")
    print(f"Graph nodes: {len(nodes)}")
    print(f"Graph edges: {len(edges)}")
    print(f"Dataset integrity: {'PASS' if valid else 'FAIL'}")
    if not valid:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
