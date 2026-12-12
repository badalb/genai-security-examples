"""Internal baseline and destination-filtered graph traversal experiments."""

from collections import deque
from dataclasses import dataclass

from .repository import get_document_by_id, get_graph_node_by_id, get_outgoing_edges

from .authorization import is_authorized, validate_user_context

from .models import GraphEdge, GraphNode, UserContext


@dataclass
class GraphTraversalResult:
    node: GraphNode
    depth: int
    path: list[str]


def is_node_authorized(
    user: UserContext,
    node: GraphNode
) -> bool:

    if not validate_user_context(user=user):
        return False

    if not isinstance(node, GraphNode):
        return False

    node_id = getattr(node, "node_id", None)

    if not isinstance(node_id, str) or not node_id.strip():
        return False

    document_id = getattr(node, "document_id", None)

    if not isinstance(document_id, str) or not document_id.strip():
        return False

    try:
        document = get_document_by_id(
            document_id=document_id
        )

        if document is None:
            return False

        if getattr(document, "document_id", None) != document_id:
            return False

        return is_authorized(
            user=user,
            document=document
        )

    except Exception:
        return False


def _is_nonblank_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _resolve_node(node_id: str) -> GraphNode | None:
    try:
        node = get_graph_node_by_id(node_id)
    except Exception:
        return None

    if (
        not isinstance(node, GraphNode)
        or getattr(node, "node_id", None) != node_id
        or not all(
            _is_nonblank_string(getattr(node, field, None))
            for field in ("name", "node_type", "document_id")
        )
    ):
        return None
    return node


def _outgoing_targets(node_id: str) -> list[str]:
    try:
        edges = get_outgoing_edges(node_id)
    except Exception:
        return []

    if not isinstance(edges, list):
        return []
    targets = set()
    for edge in edges:
        if not isinstance(edge, GraphEdge) or getattr(edge, "source_node_id", None) != node_id:
            continue
        target = getattr(edge, "target_node_id", None)
        if _is_nonblank_string(target) and _is_nonblank_string(getattr(edge, "relationship_type", None)):
            targets.add(target)
    return sorted(targets)


def traverse_baseline(start_node_id: str, max_depth: int = 2) -> list[GraphTraversalResult]:
    """Traverse directed edges without authorization for internal experiments."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise ValueError("max_depth must be a non-negative integer.")
    if not _is_nonblank_string(start_node_id):
        return []

    start = _resolve_node(start_node_id)
    if start is None:
        return []

    queue = deque([GraphTraversalResult(start, 0, [start_node_id])])
    visited = {start_node_id}
    results = []
    while queue:
        current = queue.popleft()
        results.append(current)
        if current.depth == max_depth:
            continue
        for target_id in _outgoing_targets(current.node.node_id):
            if target_id in visited:
                continue
            target = _resolve_node(target_id)
            if target is None:
                continue
            visited.add(target_id)
            queue.append(GraphTraversalResult(target, current.depth + 1, [*current.path, target_id]))
    return results


def traverse_post_filtered(
    user: UserContext, start_node_id: str, max_depth: int = 2
) -> list[GraphTraversalResult]:
    """Filter destination nodes only. Paths can still expose unauthorized IDs."""
    if not validate_user_context(user):
        return []
    return [
        result for result in traverse_baseline(start_node_id, max_depth)
        if is_node_authorized(user, result.node)
    ]


def traverse_authorized(
    user: UserContext,
    start_node_id: str,
    max_depth: int = 2
) -> list[GraphTraversalResult]:

    if not validate_user_context(user):
        return []

    if (
        isinstance(max_depth, bool)
        or not isinstance(max_depth, int)
        or max_depth < 0
    ):
        raise ValueError(
            "max_depth must be a non-negative integer."
        )

    if not _is_nonblank_string(start_node_id):
        return []

    start = _resolve_node(start_node_id)

    if start is None:
        return []

    if not is_node_authorized(user=user, node=start):
        return []

    queue = deque([
        GraphTraversalResult(start, 0, [start_node_id])
    ])

    visited = {start_node_id}
    results = []

    while queue:
        current = queue.popleft()
        results.append(current)

        if current.depth == max_depth:
            continue

        for target_id in _outgoing_targets(current.node.node_id):

            if target_id in visited:
                continue

            target = _resolve_node(target_id)

            if target is None:
                continue

            # Security boundary
            if not is_node_authorized(user=user, node=target):
                continue

            visited.add(target_id)

            queue.append(
                GraphTraversalResult(
                    target,
                    current.depth + 1,
                    [*current.path, target_id]
                )
            )

    return results

