from __future__ import annotations
from typing import List
from opspg.models.graph import NodeStatus
from opspg.store.base import GraphStore


def handle_deploy_drift(store: GraphStore, removed_components: List[str]) -> List[str]:
    """Atomically marks any ACTIVE node depending on removed components as STALE."""
    removed_set = set(removed_components)
    evicted: List[str] = []
    graph = store.get_graph()
    for node_id, node in graph.nodes.items():
        if node.status == NodeStatus.ACTIVE and removed_set.intersection(node.service_dependencies):
            store.update_node_status(node_id, NodeStatus.STALE)
            evicted.append(node_id)
    return evicted
