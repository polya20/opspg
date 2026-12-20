from __future__ import annotations
import json
import sqlite3
from typing import List, Optional
import networkx as nx
from opspg.models.evolution import GraphMutationProposal, RejectionRecord
from opspg.models.graph import Edge, Node, NodeStatus, ProceduralGraph
from opspg.models.incident import TrajectoryStep
from opspg.store.base import GraphStore


class SQLiteGraphStore(GraphStore):
    """Persistent SQLite + NetworkX graph store for MVP and deterministic tests."""

    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.nx_graph = nx.DiGraph()
        self.version = 1
        self._init_db()
        self._load_into_memory()

    def _init_db(self) -> None:
        cur = self.conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS edges (
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                data TEXT NOT NULL,
                PRIMARY KEY (source_id, target_id)
            );
            CREATE TABLE IF NOT EXISTS trajectories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS rejections (
                signature TEXT PRIMARY KEY,
                data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proposals (
                proposal_id TEXT PRIMARY KEY,
                data TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def _load_into_memory(self) -> None:
        cur = self.conn.cursor()
        for (data,) in cur.execute("SELECT data FROM nodes"):
            node = Node.model_validate_json(data)
            self.nx_graph.add_node(node.id, data=node)
        for (data,) in cur.execute("SELECT data FROM edges"):
            edge = Edge.model_validate_json(data)
            self.nx_graph.add_edge(edge.source_node_id, edge.target_node_id, data=edge)

    def add_node(self, node: Node) -> None:
        self.nx_graph.add_node(node.id, data=node)
        self.conn.execute(
            "INSERT OR REPLACE INTO nodes (id, data) VALUES (?, ?)",
            (node.id, node.model_dump_json()),
        )
        self.conn.commit()

    def get_node(self, node_id: str) -> Optional[Node]:
        if not self.nx_graph.has_node(node_id):
            return None
        return self.nx_graph.nodes[node_id]["data"]

    def update_node_status(self, node_id: str, status: NodeStatus) -> None:
        node = self.get_node(node_id)
        if node is None:
            return
        updated = node.model_copy(update={"status": status})
        self.add_node(updated)

    def add_edge(self, edge: Edge) -> None:
        self.nx_graph.add_edge(edge.source_node_id, edge.target_node_id, data=edge)
        self.conn.execute(
            "INSERT OR REPLACE INTO edges (source_id, target_id, data) VALUES (?, ?, ?)",
            (edge.source_node_id, edge.target_node_id, edge.model_dump_json()),
        )
        self.conn.commit()

    def get_outgoing_edges(self, node_id: str, active_only: bool = True) -> List[Edge]:
        if not self.nx_graph.has_node(node_id):
            return []
        edges: List[Edge] = []
        for _, target, edata in self.nx_graph.out_edges(node_id, data=True):
            target_node = self.get_node(target)
            if active_only and (target_node is None or target_node.status != NodeStatus.ACTIVE):
                continue
            edges.append(edata["data"])
        return sorted(edges, key=lambda e: e.priority, reverse=True)

    def get_graph(self) -> ProceduralGraph:
        nodes = {nid: data["data"] for nid, data in self.nx_graph.nodes(data=True)}
        edges = [data["data"] for _, _, data in self.nx_graph.edges(data=True)]
        return ProceduralGraph(version=self.version, nodes=nodes, edges=edges)

    def append_trajectory(self, step: TrajectoryStep) -> None:
        self.conn.execute(
            "INSERT INTO trajectories (incident_id, data) VALUES (?, ?)",
            (step.incident_id, step.model_dump_json()),
        )
        self.conn.commit()

    def get_trajectories(self, incident_id: Optional[str] = None) -> List[TrajectoryStep]:
        cur = self.conn.cursor()
        if incident_id:
            rows = cur.execute(
                "SELECT data FROM trajectories WHERE incident_id = ? ORDER BY id ASC",
                (incident_id,),
            ).fetchall()
        else:
            rows = cur.execute("SELECT data FROM trajectories ORDER BY id ASC").fetchall()
        return [TrajectoryStep.model_validate_json(r[0]) for r in rows]

    def add_rejection(self, record: RejectionRecord) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO rejections (signature, data) VALUES (?, ?)",
            (record.signature, record.model_dump_json()),
        )
        self.conn.commit()

    def is_rejected(self, signature: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM rejections WHERE signature = ?", (signature,)
        ).fetchone()
        return row is not None

    def save_proposal(self, proposal: GraphMutationProposal) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO proposals (proposal_id, data) VALUES (?, ?)",
            (proposal.proposal_id, proposal.model_dump_json()),
        )
        self.conn.commit()

    def get_proposal(self, proposal_id: str) -> Optional[GraphMutationProposal]:
        row = self.conn.execute(
            "SELECT data FROM proposals WHERE proposal_id = ?", (proposal_id,)
        ).fetchone()
        return GraphMutationProposal.model_validate_json(row[0]) if row else None
