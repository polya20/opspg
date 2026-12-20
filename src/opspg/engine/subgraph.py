from __future__ import annotations
import json
from typing import Tuple
from opspg.models.graph import Edge, NodeStatus, ProceduralGraph
from opspg.store.base import GraphStore


def estimate_tokens(text: str) -> int:
    # Conservative 1 token ~= 4 chars approximation
    return max(1, (len(text) + 3) // 4)


def extract_2_hop_subgraph(
    store: GraphStore, active_node_id: str, max_tokens: int = 1500
) -> Tuple[ProceduralGraph, str]:
    """Extracts active 2-hop outgoing neighborhood strictly within max_tokens."""
    root = store.get_node(active_node_id)
    if root is None or root.status != NodeStatus.ACTIVE:
        empty = ProceduralGraph()
        return empty, "{}"

    nodes = {root.id: root}
    hop1_edges = store.get_outgoing_edges(root.id, active_only=True)
    hop2_edges: list[Edge] = []

    for e1 in hop1_edges:
        t1 = store.get_node(e1.target_node_id)
        if t1 and t1.status == NodeStatus.ACTIVE:
            nodes[t1.id] = t1
            for e2 in store.get_outgoing_edges(t1.id, active_only=True):
                t2 = store.get_node(e2.target_node_id)
                if t2 and t2.status == NodeStatus.ACTIVE:
                    nodes[t2.id] = t2
                    hop2_edges.append(e2)

    # Sort 2nd-hop edges by priority descending so we trim lowest-priority first
    hop2_edges.sort(key=lambda e: e.priority, reverse=True)
    kept_edges = list(hop1_edges) + list(hop2_edges)

    def _serialize(edge_list: list[Edge]) -> str:
        referenced = {root.id}
        for e in edge_list:
            referenced.add(e.source_node_id)
            referenced.add(e.target_node_id)
        payload = {
            "active_node": root.id,
            "nodes": [nodes[nid].model_dump(include={"id", "name", "action_type", "sdk_handler"}) for nid in referenced if nid in nodes],
            "edges": [e.model_dump() for e in edge_list],
        }
        return json.dumps(payload, separators=(",", ":"))

    serialized = _serialize(kept_edges)
    while estimate_tokens(serialized) > max_tokens and kept_edges:
        kept_edges.pop()
        serialized = _serialize(kept_edges)

    referenced = {root.id}
    for e in kept_edges:
        referenced.add(e.source_node_id)
        referenced.add(e.target_node_id)

    pg = ProceduralGraph(
        nodes={nid: nodes[nid] for nid in referenced if nid in nodes},
        edges=kept_edges,
    )
    return pg, serialized
