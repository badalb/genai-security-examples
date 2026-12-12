from dataclasses import replace
from unittest.mock import patch

import pytest

from src.concept_06_secure_rag import graph_retrieval as graph
from src.concept_06_secure_rag.models import GraphEdge, GraphNode
from src.concept_06_secure_rag.repository import (
    get_all_graph_edges, get_all_graph_nodes, get_document_by_id, get_graph_node_by_id,
    get_user_by_id,
)


def ids(results):
    return [result.node.node_id for result in results]


@pytest.mark.parametrize(("user", "node", "allowed"), [
    ("USER-003", "NODE-001", True),
    ("USER-004", "NODE-002", True),
    ("USER-003", "NODE-003", True),
    ("USER-004", "NODE-003", False),
    ("USER-003", "NODE-004", True),
    ("USER-005", "NODE-004", False),
    ("USER-001", "NODE-006", True),
    ("USER-003", "NODE-006", False),
    ("USER-002", "NODE-006", False),
    ("USER-010", "NODE-012", True),
])
def test_node_authorization(user, node, allowed):
    assert graph.is_node_authorized(get_user_by_id(user), get_graph_node_by_id(node)) is allowed


@pytest.mark.parametrize("node", [
    None, {}, GraphNode.__new__(GraphNode),
    GraphNode("A", "A", "TEST", ""),
    GraphNode("A", "A", "TEST", None),
    GraphNode("A", "A", "TEST", "UNKNOWN"),
])
def test_invalid_node_authorization(node):
    assert not graph.is_node_authorized(get_user_by_id("USER-003"), node)


def test_missing_node_id_is_denied_before_document_lookup():
    node = get_graph_node_by_id("NODE-001")
    del node.node_id
    with patch.object(graph, "get_document_by_id") as lookup:
        assert graph.is_node_authorized(get_user_by_id("USER-003"), node) is False
    lookup.assert_not_called()


@pytest.mark.parametrize("node_id", [None, "", " \t", 42])
def test_invalid_node_id_is_denied_before_document_lookup(node_id):
    node = replace(get_graph_node_by_id("NODE-001"), node_id=node_id)
    with patch.object(graph, "get_document_by_id") as lookup:
        assert graph.is_node_authorized(get_user_by_id("USER-003"), node) is False
    lookup.assert_not_called()


def test_mismatched_public_document_cannot_authorize_restricted_node():
    node = get_graph_node_by_id("NODE-006")
    public_document = get_document_by_id("DOC-001")
    with patch.object(graph, "get_document_by_id", return_value=public_document) as lookup, \
         patch.object(graph, "is_authorized", wraps=graph.is_authorized) as authorize:
        assert graph.is_node_authorized(get_user_by_id("USER-003"), node) is False
    lookup.assert_called_once_with(document_id="DOC-006")
    authorize.assert_not_called()


def test_repository_document_missing_id_is_denied_before_policy_check():
    node = get_graph_node_by_id("NODE-001")
    document = get_document_by_id("DOC-001")
    del document.document_id
    with patch.object(graph, "get_document_by_id", return_value=document) as lookup, \
         patch.object(graph, "is_authorized", wraps=graph.is_authorized) as authorize:
        assert graph.is_node_authorized(get_user_by_id("USER-003"), node) is False
    lookup.assert_called_once_with(document_id="DOC-001")
    authorize.assert_not_called()


def test_matching_restricted_document_is_authorized_for_eligible_user():
    user = get_user_by_id("USER-001")
    node = get_graph_node_by_id("NODE-006")
    document = get_document_by_id("DOC-006")
    with patch.object(graph, "get_document_by_id", return_value=document) as lookup, \
         patch.object(graph, "is_authorized", wraps=graph.is_authorized) as authorize:
        assert graph.is_node_authorized(user, node) is True
    lookup.assert_called_once_with(document_id="DOC-006")
    authorize.assert_called_once_with(user=user, document=document)


@pytest.mark.parametrize("dependency", ["get_document_by_id", "is_authorized"])
def test_node_authorization_denies_on_repository_or_policy_exception(dependency):
    with patch.object(graph, dependency, side_effect=RuntimeError("synthetic failure")):
        assert not graph.is_node_authorized(get_user_by_id("USER-003"), get_graph_node_by_id("NODE-001"))


@pytest.mark.parametrize("invalid_user", [None, {}, replace(get_user_by_id("USER-003"), roles=set())])
def test_invalid_user_is_rejected_before_repository_access(invalid_user):
    with patch.object(graph, "get_graph_node_by_id") as nodes, \
         patch.object(graph, "get_outgoing_edges") as edges, \
         patch.object(graph, "get_document_by_id") as documents:
        assert not graph.is_node_authorized(invalid_user, get_graph_node_by_id("NODE-001"))
        assert graph.traverse_post_filtered(invalid_user, "NODE-009") == []
    nodes.assert_not_called()
    edges.assert_not_called()
    documents.assert_not_called()


@pytest.mark.parametrize(("depth", "expected"), [
    (0, ["NODE-009"]),
    (1, ["NODE-009", "NODE-004", "NODE-008"]),
    (2, ["NODE-009", "NODE-004", "NODE-008", "NODE-001", "NODE-003", "NODE-010", "NODE-011", "NODE-012"]),
    (3, ["NODE-009", "NODE-004", "NODE-008", "NODE-001", "NODE-003", "NODE-010", "NODE-011", "NODE-012",
         "NODE-002", "NODE-005", "NODE-006", "NODE-007"]),
])
def test_fixture_bfs_order_and_depth(depth, expected):
    results = graph.traverse_baseline("NODE-009", depth)
    assert ids(results) == expected
    assert all(result.depth == len(result.path) - 1 <= depth for result in results)
    assert all(result.path[0] == "NODE-009" and result.path[-1] == result.node.node_id for result in results)


def test_depth_zero_resolves_start_without_requesting_edges():
    with patch.object(graph, "get_outgoing_edges") as edges:
        assert ids(graph.traverse_baseline("NODE-009", 0)) == ["NODE-009"]
    edges.assert_not_called()


@pytest.mark.parametrize("depth", [-1, True, False, None, "2", 2.0])
def test_invalid_depth_rejected_before_repository_access(depth):
    with patch.object(graph, "get_graph_node_by_id") as lookup:
        with pytest.raises(ValueError, match="non-negative integer"):
            graph.traverse_baseline("NODE-009", depth)
        with pytest.raises(ValueError, match="non-negative integer"):
            graph.traverse_post_filtered(get_user_by_id("USER-004"), "NODE-009", depth)
    lookup.assert_not_called()


@pytest.mark.parametrize("start", [None, 7, "", " \t", "UNKNOWN"])
def test_invalid_or_unknown_start_returns_empty(start):
    with patch.object(graph, "get_graph_node_by_id", wraps=get_graph_node_by_id) as lookup, \
         patch.object(graph, "get_outgoing_edges") as edges:
        assert graph.traverse_baseline(start) == []
    edges.assert_not_called()
    if start == "UNKNOWN":
        lookup.assert_called_once_with(start)
    else:
        lookup.assert_not_called()


def test_directed_edges_are_not_followed_in_reverse():
    assert ids(graph.traverse_baseline("NODE-001", 5)) == ["NODE-001"]


def test_bfs_preserves_first_shortest_path_despite_duplicates_cycles_and_later_paths():
    nodes = {name: GraphNode(name, name, "TEST", "DOC-001") for name in "ABCDE"}
    edges = {
        "A": [GraphEdge("A", target, "TEST") for target in "CBBAE"],
        "B": [GraphEdge("B", target, "TEST") for target in "ED"],
        "C": [GraphEdge("C", "D", "TEST")],
        "D": [GraphEdge("D", "A", "TEST")],
    }
    with patch.object(graph, "get_graph_node_by_id", side_effect=nodes.get) as lookup, \
         patch.object(graph, "get_outgoing_edges", side_effect=lambda node_id: edges.get(node_id, [])):
        results = graph.traverse_baseline("A", 8)
    assert ids(results) == ["A", "B", "C", "E", "D"]
    assert {row.node.node_id: row.path for row in results} == {
        "A": ["A"], "B": ["A", "B"], "C": ["A", "C"], "E": ["A", "E"], "D": ["A", "B", "D"],
    }
    assert lookup.call_count == 5


def test_malformed_edges_and_missing_or_malformed_targets_are_skipped():
    start = GraphNode("A", "A", "TEST", "DOC-001")
    nodes = {
        "A": start, "B": GraphNode("B", "B", "TEST", "DOC-001"),
        "C": GraphNode("C", "C", "TEST", None), "D": GraphNode("WRONG", "D", "TEST", "DOC-001"),
        "E": GraphNode.__new__(GraphNode),
    }
    edges = [
        None, {}, GraphEdge.__new__(GraphEdge), GraphEdge("A", None, "TEST"),
        GraphEdge("A", " ", "TEST"), GraphEdge("B", "B", "TEST"),
        GraphEdge("A", "B", None), *[GraphEdge("A", target, "TEST") for target in "BCDEX"],
    ]
    with patch.object(graph, "get_graph_node_by_id", side_effect=nodes.get), \
         patch.object(graph, "get_outgoing_edges", return_value=edges):
        assert ids(graph.traverse_baseline("A")) == ["A", "B"]


@pytest.mark.parametrize("dependency", ["get_graph_node_by_id", "get_outgoing_edges"])
def test_graph_repository_errors_skip_failed_lookup_or_branch(dependency):
    with patch.object(graph, dependency, side_effect=RuntimeError("synthetic failure")):
        expected = [] if dependency == "get_graph_node_by_id" else ["NODE-009"]
        assert ids(graph.traverse_baseline("NODE-009")) == expected


def test_post_filter_keeps_authorized_destinations_and_original_unauthorized_path_segments():
    user = get_user_by_id("USER-004")
    baseline = graph.traverse_baseline("NODE-009", 3)
    post = graph.traverse_post_filtered(user, "NODE-009", 3)
    assert post == [baseline[index] for index in (0, 2, 3, 8)]
    assert ids(post) == ["NODE-009", "NODE-008", "NODE-001", "NODE-002"]
    assert post[-1].path == ["NODE-009", "NODE-004", "NODE-003", "NODE-002"]
    assert all(not graph.is_node_authorized(user, get_graph_node_by_id(node_id))
               for node_id in post[-1].path[1:-1])


def test_post_filter_can_return_public_destination_from_unauthorized_start():
    user = get_user_by_id("USER-004")
    assert graph.traverse_post_filtered(user, "NODE-003", 0) == []
    results = graph.traverse_post_filtered(user, "NODE-003", 1)
    assert ids(results) == ["NODE-001", "NODE-002", "NODE-008"]
    assert all(result.path[0] == "NODE-003" for result in results)


def test_traversal_does_not_mutate_fixtures():
    nodes = get_all_graph_nodes()
    edges = get_all_graph_edges()
    graph.traverse_baseline("NODE-003", 5)
    graph.traverse_post_filtered(get_user_by_id("USER-003"), "NODE-003", 5)
    assert get_all_graph_nodes() == nodes
    assert get_all_graph_edges() == edges


@pytest.mark.parametrize(("user", "node", "allowed"), [
    ("USER-003", "NODE-001", True),
    ("USER-004", "NODE-009", True),
    ("USER-003", "NODE-009", False),
    ("USER-005", "NODE-004", False),
    ("USER-005", "NODE-005", True),
    ("USER-001", "NODE-006", True),
    ("USER-003", "NODE-006", False),
    ("USER-010", "NODE-012", True),
])
def test_authorized_traversal_start_policy(user, node, allowed):
    with patch.object(graph, "get_outgoing_edges") as outgoing:
        results = graph.traverse_authorized(get_user_by_id(user), node, 0 if allowed else 3)
    assert ids(results) == ([node] if allowed else [])
    outgoing.assert_not_called()


@pytest.mark.parametrize("user", [None, {}, replace(get_user_by_id("USER-004"), roles=set())])
def test_authorized_traversal_invalid_identity_uses_no_repository(user):
    with patch.object(graph, "get_graph_node_by_id") as nodes, \
         patch.object(graph, "get_document_by_id") as documents, \
         patch.object(graph, "get_outgoing_edges") as outgoing:
        assert graph.traverse_authorized(user, "NODE-009", 3) == []
    for lookup in (nodes, documents, outgoing):
        lookup.assert_not_called()


@pytest.mark.parametrize("depth", [-1, True, False, 1.0, "1", None])
def test_authorized_traversal_rejects_invalid_depth(depth):
    with patch.object(graph, "get_graph_node_by_id") as lookup, pytest.raises(ValueError):
        graph.traverse_authorized(get_user_by_id("USER-004"), "NODE-009", depth)
    lookup.assert_not_called()


@pytest.mark.parametrize("start", [None, "", " \t", 7, "UNKNOWN"])
def test_authorized_traversal_rejects_invalid_or_unknown_start(start):
    with patch.object(graph, "get_outgoing_edges") as outgoing:
        assert graph.traverse_authorized(get_user_by_id("USER-004"), start) == []
    outgoing.assert_not_called()


@pytest.mark.parametrize("node", [
    None, {}, GraphNode.__new__(GraphNode), GraphNode("OTHER", "N", "TEST", "DOC-001"),
    GraphNode("N", None, "TEST", "DOC-001"), GraphNode("N", " ", "TEST", "DOC-001"),
    GraphNode("N", "N", 5, "DOC-001"), GraphNode("N", "N", "TEST", ""),
])
def test_resolve_node_rejects_malformed_authoritative_response(node):
    with patch.object(graph, "get_graph_node_by_id", return_value=node):
        assert graph._resolve_node("N") is None


def test_resolve_node_accepts_matching_well_formed_authoritative_response():
    node = GraphNode("N", "N", "TEST", "DOC-001")
    with patch.object(graph, "get_graph_node_by_id", return_value=node):
        assert graph._resolve_node("N") is node
    del node.node_type
    with patch.object(graph, "get_graph_node_by_id", return_value=node):
        assert graph._resolve_node("N") is None


def test_repository_helper_exceptions_and_malformed_edge_responses():
    with patch.object(graph, "get_graph_node_by_id", side_effect=RuntimeError):
        assert graph._resolve_node("N") is None
    with patch.object(graph, "get_outgoing_edges", side_effect=RuntimeError):
        assert graph._outgoing_targets("N") == []
    for malformed in (None, {}, (GraphEdge("N", "B", "TEST"),)):
        with patch.object(graph, "get_outgoing_edges", return_value=malformed):
            assert graph._outgoing_targets("N") == []
    edges = [
        GraphEdge("N", "C", "TEST"), None, GraphEdge.__new__(GraphEdge), GraphEdge("N", "B", "TEST"),
        GraphEdge("N", "B", "TEST"), GraphEdge("OTHER", "Z", "TEST"),
        GraphEdge("N", " ", "TEST"), GraphEdge("N", "K", None),
    ]
    with patch.object(graph, "get_outgoing_edges", return_value=edges):
        assert graph._outgoing_targets("N") == ["B", "C"]


@pytest.mark.parametrize("dependency", ["get_document_by_id", "is_authorized"])
def test_authorized_traversal_rejects_start_on_authorization_errors(dependency):
    with patch.object(graph, dependency, side_effect=RuntimeError), \
         patch.object(graph, "get_outgoing_edges") as outgoing:
        assert graph.traverse_authorized(get_user_by_id("USER-004"), "NODE-009", 3) == []
    outgoing.assert_not_called()


def test_authorized_traversal_rejects_start_when_repository_document_mismatches():
    with patch.object(graph, "get_document_by_id", return_value=get_document_by_id("DOC-001")), \
         patch.object(graph, "get_outgoing_edges") as outgoing:
        assert graph.traverse_authorized(get_user_by_id("USER-004"), "NODE-009", 3) == []
    outgoing.assert_not_called()


def test_authorized_traversal_handles_empty_graph_and_failed_edges():
    user = get_user_by_id("USER-004")
    with patch.object(graph, "get_graph_node_by_id", return_value=None):
        assert graph.traverse_authorized(user, "NODE-009") == []
    with patch.object(graph, "get_outgoing_edges", side_effect=RuntimeError):
        assert ids(graph.traverse_authorized(user, "NODE-009")) == ["NODE-009"]


def test_authorized_traversal_bfs_order_and_cycles_in_an_all_public_graph():
    user = get_user_by_id("USER-004")
    nodes = {node: GraphNode(node, node, "TEST", "DOC-001") for node in "ABCD"}
    edges = {
        "A": [GraphEdge("A", target, "TEST") for target in ("C", "A", "B", "B", "MISSING")],
        "B": [GraphEdge("B", "D", "TEST"), GraphEdge("B", "A", "TEST")],
        "C": [GraphEdge("C", "D", "TEST")],
    }
    with patch.object(graph, "get_graph_node_by_id", side_effect=nodes.get), \
         patch.object(graph, "get_outgoing_edges", side_effect=lambda node: edges.get(node, [])):
        results = graph.traverse_authorized(user, "A", 3)
        assert ids(graph.traverse_authorized(user, "A", 1)) == ["A", "B", "C"]
    assert ids(results) == ["A", "B", "C", "D"]
    assert results[-1].path == ["A", "B", "D"]


def test_authorized_traversal_does_not_mutate_repository_fixtures():
    before = (get_all_graph_nodes(), get_all_graph_edges())
    graph.traverse_authorized(get_user_by_id("USER-004"), "NODE-009", 3)
    assert (get_all_graph_nodes(), get_all_graph_edges()) == before


def test_graph_evaluation_labels_and_expected_strategy_weaknesses():
    from src.concept_06_secure_rag.evaluation import evaluate_graph, graph_scenarios, summarize_graph

    cases = graph_scenarios()
    assert len({case.scenario_id for case in cases}) == len(cases) == 50
    assert {case.max_depth for case in cases} == {0, 1, 2, 3}
    alternative = next(case for case in cases if case.scenario_id == "GR-ALT-D3")
    assert alternative.expected_paths["D"] == ("A", "C", "E", "D")
    assert "F" not in alternative.expected_paths

    reports = {strategy: summarize_graph(items) for strategy, items in evaluate_graph(cases).items()}
    assert reports["baseline"]["unauthorized_expansions"] > 0
    assert reports["post_filtered"]["unauthorized_expansions"] > 0
    assert reports["post_filtered"]["unauthorized_nodes"] == 0
    assert reports["post_filtered"]["unauthorized_paths"] > 0
    assert summarize_graph([])["authorized_path_precision"] is None


def test_graph_metrics_distinguish_reachable_endpoints_from_unsafe_shortcuts():
    from src.concept_06_secure_rag.evaluation import graph_scenarios, observe_graph, summarize_graph

    case = next(case for case in graph_scenarios() if case.scenario_id == "GR-ALT-D3")
    observed = observe_graph("post_filtered", case)
    report = summarize_graph([observed])

    assert report["returned_nodes"] == 5
    assert report["unauthorized_nodes"] == 0
    assert report["unauthorized_paths"] == 2
    assert report["authorized_reachability_recall"] == 1.0
    assert report["authorized_path_precision"] == 3 / 5
    assert report["shortest_authorized_path_correctness"] == 3 / 4


def test_authorized_traversal_never_enqueues_or_expands_unauthorized_nodes():
    from src.concept_06_secure_rag.evaluation import graph_scenarios, observe_graph

    case = next(case for case in graph_scenarios() if case.scenario_id == "GR-01-D3")
    observed = observe_graph("authorized", case)
    assert set(observed.enqueued_ids) | set(observed.expanded_ids) <= case.authorized_ids


def test_authorized_traversal_excludes_known_cross_tenant_path():
    user = get_user_by_id("USER-004")
    results = graph.traverse_authorized(user, "NODE-009", 3)
    paths = [result.path for result in results]
    assert ["NODE-009", "NODE-004", "NODE-003", "NODE-002"] not in paths
    assert ["NODE-009", "NODE-008", "NODE-001"] in paths
    assert all(graph.is_node_authorized(user, get_graph_node_by_id(node))
               for path in paths for node in path)


def test_authorized_traversal_uses_alternative_authorized_path_and_excludes_unauthorized_only_destination():
    from src.concept_06_secure_rag.evaluation import graph_scenarios, observe_graph

    case = next(case for case in graph_scenarios() if case.scenario_id == "GR-ALT-D3")
    rows = observe_graph("authorized", case).returned
    paths = {row.node.node_id: tuple(row.path) for row in rows}
    assert paths.get("D") == case.expected_paths["D"]
    assert "F" not in paths


def test_authorized_traversal_resolves_an_allowed_start_only_once():
    with patch.object(graph, "get_graph_node_by_id", side_effect=[
        get_graph_node_by_id("NODE-009"), RuntimeError("synthetic failure"),
    ]) as lookup:
        assert ids(graph.traverse_authorized(get_user_by_id("USER-004"), "NODE-009", 0)) == ["NODE-009"]
    lookup.assert_called_once_with("NODE-009")


def test_authorized_traversal_returns_empty_list_on_start_lookup_error():
    with patch.object(graph, "get_graph_node_by_id", side_effect=RuntimeError("synthetic failure")), \
         patch.object(graph, "get_outgoing_edges") as outgoing:
        assert graph.traverse_authorized(get_user_by_id("USER-004"), "NODE-009") == []
    outgoing.assert_not_called()


def test_authorized_traversal_rejects_mismatched_second_start_lookup():
    with patch.object(graph, "get_graph_node_by_id", side_effect=[
        get_graph_node_by_id("NODE-003"), get_graph_node_by_id("NODE-001"),
    ]) as lookup:
        assert graph.traverse_authorized(get_user_by_id("USER-004"), "NODE-003", 0) == []
    lookup.assert_called_once_with("NODE-003")
