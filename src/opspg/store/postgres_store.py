from __future__ import annotations

import json
from typing import Any, List, Optional, Protocol
import networkx as nx

from opspg.models.evolution import GraphMutationProposal, RejectionRecord
from opspg.models.graph import Edge, Node, NodeStatus, ProceduralGraph
from opspg.models.incident import TrajectoryStep
from opspg.store.base import GraphStore


class _DBAPICursor(Protocol):
    def execute(self, sql: str, params: Any = None) -> Any: ...
    def fetchone(self) -> Any: ...
    def fetchall(self) -> List[Any]: ...


class _DBAPIConnection(Protocol):
    def cursor(self) -> _DBAPICursor: ...
    def commit(self) -> None: ...


class PostgresGraphStore(GraphStore):
    """Production PostgreSQL (JSONB + ACID) + in-memory NetworkX compiled DAG GraphStore.

    Supports either:
      - `dsn="postgresql://user:pass@host:5432/opspg"` (uses `psycopg` v3 or `psycopg2`), or
      - an injected DB-API 2.0 `conn` (for connection pools or offline test harnesses).

    Keeps an in-memory compiled NetworkX mirror for sub-millisecond 2-hop extraction on
    the hot path, backed by transactional PostgreSQL tables for HA persistence, immutable
    trajectory auditing, and `H_rejected` rejection memory.
    """

    SCHEMA_SQL: List[str] = [
        """
        CREATE TABLE IF NOT EXISTS opspg_nodes (
            id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            data JSONB NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS opspg_edges (
            source_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            priority INTEGER NOT NULL DEFAULT 0,
            data JSONB NOT NULL,
            PRIMARY KEY (source_id, target_id)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_opspg_edges_source ON opspg_edges (source_id)",
        """
        CREATE TABLE IF NOT EXISTS opspg_trajectories (
            id BIGSERIAL PRIMARY KEY,
            incident_id TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            data JSONB NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_opspg_traj_incident ON opspg_trajectories (incident_id)",
        """
        CREATE TABLE IF NOT EXISTS opspg_rejections (
            signature TEXT PRIMARY KEY,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            data JSONB NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS opspg_proposals (
            proposal_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            data JSONB NOT NULL
        )
        """,
    ]

    def __init__(
        self,
        dsn: Optional[str] = None,
        *,
        conn: Optional[_DBAPIConnection] = None,
        paramstyle: str = "%s",
        auto_init_schema: bool = True,
    ) -> None:
        if conn is not None:
            self.conn: _DBAPIConnection = conn
        elif dsn is not None:
            self.conn = self._connect(dsn)
        else:
            raise ValueError("PostgresGraphStore requires either `dsn` or an injected DB-API `conn`.")
        self.dsn = dsn
        self._ph = paramstyle
        self.nx_graph = nx.DiGraph()
        self.version = 1
        if auto_init_schema:
            self._init_schema()
        self.refresh_from_db()

    @staticmethod
    def _connect(dsn: str) -> _DBAPIConnection:
        try:
            import psycopg  # type: ignore

            return psycopg.connect(dsn)
        except ImportError:
            try:
                import psycopg2  # type: ignore

                return psycopg2.connect(dsn)
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL driver not installed. Install with: pip install 'opspg[postgres]' (psycopg[binary])."
                ) from exc

    def _q(self, sql: str) -> str:
        return sql if self._ph == "%s" else sql.replace("%s", self._ph)

    @staticmethod
    def _decode_json(val: Any) -> str:
        if isinstance(val, (dict, list)):
            return json.dumps(val)
        return str(val)

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        for stmt in self.SCHEMA_SQL:
            cur.execute(stmt)
        self.conn.commit()

    def refresh_from_db(self) -> None:
        """Reload the compiled in-memory NetworkX DAG mirror from PostgreSQL."""
        self.nx_graph.clear()
        cur = self.conn.cursor()
        cur.execute("SELECT data FROM opspg_nodes")
        for (raw,) in cur.fetchall():
            node = Node.model_validate_json(self._decode_json(raw))
            self.nx_graph.add_node(node.id, data=node)
        cur.execute("SELECT data FROM opspg_edges")
        for (raw,) in cur.fetchall():
            edge = Edge.model_validate_json(self._decode_json(raw))
            self.nx_graph.add_edge(edge.source_node_id, edge.target_node_id, data=edge)

    def add_node(self, node: Node) -> None:
        self.nx_graph.add_node(node.id, data=node)
        cur = self.conn.cursor()
        cur.execute(
            self._q(
                """
                INSERT INTO opspg_nodes (id, status, data)
                VALUES (%s, %s, %s)
                ON CONFLICT (id) DO UPDATE
                SET status = EXCLUDED.status, data = EXCLUDED.data
                """
            ),
            (node.id, node.status.value, node.model_dump_json()),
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
        cur = self.conn.cursor()
        cur.execute(
            self._q(
                """
                INSERT INTO opspg_edges (source_id, target_id, priority, data)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (source_id, target_id) DO UPDATE
                SET priority = EXCLUDED.priority, data = EXCLUDED.data
                """
            ),
            (edge.source_node_id, edge.target_node_id, edge.priority, edge.model_dump_json()),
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
        cur = self.conn.cursor()
        cur.execute(
            self._q("INSERT INTO opspg_trajectories (incident_id, data) VALUES (%s, %s)"),
            (step.incident_id, step.model_dump_json()),
        )
        self.conn.commit()

    def get_trajectories(self, incident_id: Optional[str] = None) -> List[TrajectoryStep]:
        cur = self.conn.cursor()
        if incident_id:
            cur.execute(
                self._q("SELECT data FROM opspg_trajectories WHERE incident_id = %s ORDER BY id ASC"),
                (incident_id,),
            )
        else:
            cur.execute("SELECT data FROM opspg_trajectories ORDER BY id ASC")
        return [TrajectoryStep.model_validate_json(self._decode_json(r[0])) for r in cur.fetchall()]

    def add_rejection(self, record: RejectionRecord) -> None:
        cur = self.conn.cursor()
        cur.execute(
            self._q(
                """
                INSERT INTO opspg_rejections (signature, data)
                VALUES (%s, %s)
                ON CONFLICT (signature) DO UPDATE SET data = EXCLUDED.data
                """
            ),
            (record.signature, record.model_dump_json()),
        )
        self.conn.commit()

    def is_rejected(self, signature: str) -> bool:
        cur = self.conn.cursor()
        cur.execute(self._q("SELECT 1 FROM opspg_rejections WHERE signature = %s"), (signature,))
        return cur.fetchone() is not None

    def save_proposal(self, proposal: GraphMutationProposal) -> None:
        cur = self.conn.cursor()
        cur.execute(
            self._q(
                """
                INSERT INTO opspg_proposals (proposal_id, status, data)
                VALUES (%s, %s, %s)
                ON CONFLICT (proposal_id) DO UPDATE
                SET status = EXCLUDED.status, data = EXCLUDED.data
                """
            ),
            (proposal.proposal_id, proposal.status.value, proposal.model_dump_json()),
        )
        self.conn.commit()

    def get_proposal(self, proposal_id: str) -> Optional[GraphMutationProposal]:
        cur = self.conn.cursor()
        cur.execute(
            self._q("SELECT data FROM opspg_proposals WHERE proposal_id = %s"),
            (proposal_id,),
        )
        row = cur.fetchone()
        return GraphMutationProposal.model_validate_json(self._decode_json(row[0])) if row else None
