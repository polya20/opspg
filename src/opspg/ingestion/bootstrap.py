from __future__ import annotations
from pathlib import Path
import yaml
from opspg.models.graph import Edge, Node
from opspg.store.base import GraphStore


def load_baseline_graph(store: GraphStore, yaml_path: str | Path) -> None:
    data = yaml.safe_load(Path(yaml_path).read_text(encoding="utf-8"))
    for n in data.get("nodes", []):
        store.add_node(Node.model_validate(n))
    for e in data.get("edges", []):
        store.add_edge(Edge.model_validate(e))
