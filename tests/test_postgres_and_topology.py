from __future__ import annotations

import sqlite3
from pathlib import Path

from opspg.engine.runtime import OnlineInferenceRuntime
from opspg.engine.solver import StubSolverClient
from opspg.execution.adapters.topology_advisory import TemporalTopologyAdvisoryAdapter
from opspg.execution.policy import PolicyEngine
from opspg.execution.registry import AdapterRegistry
from opspg.ingestion.bootstrap import load_baseline_graph
from opspg.models.evolution import GraphMutationProposal, MutationType, ProposalStatus, RejectionRecord
from opspg.models.graph import NodeStatus
from opspg.models.incident import IncidentContext, IncidentStatus, TrajectoryStep
from opspg.store.postgres_store import PostgresGraphStore

CORE_BASELINE = Path(__file__).resolve().parents[1] / "baselines" / "core_sre_graph.yaml"


class _PostgresCompatSQLiteConn:
    """Offline DB-API 2.0 shim translating Postgres DDL types for unit testing PostgresGraphStore."""

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:")

    class _Cur:
        def __init__(self, inner: sqlite3.Cursor) -> None:
            self._inner = inner

        def execute(self, sql: str, params=None):
            translated = (
                sql.replace("BIGSERIAL PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT")
                .replace("JSONB", "TEXT")
                .replace("TIMESTAMPTZ NOT NULL DEFAULT NOW()", "TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP")
                .replace("%s", "?")
            )
            if params is None:
                return self._inner.execute(translated)
            return self._inner.execute(translated, params)

        def fetchone(self):
            return self._inner.fetchone()

        def fetchall(self):
            return self._inner.fetchall()

    def cursor(self):
        return self._Cur(self._conn.cursor())

    def commit(self) -> None:
        self._conn.commit()


def test_tc40_postgres_graph_store_crud_reload_rejection_and_runtime_traversal():
    conn = _PostgresCompatSQLiteConn()
    store = PostgresGraphStore(conn=conn, paramstyle="%s")
    load_baseline_graph(store, CORE_BASELINE)

    # 1. Verify full graph persisted and reloads cleanly into a second replica store
    replica = PostgresGraphStore(conn=conn, paramstyle="%s", auto_init_schema=False)
    graph = replica.get_graph()
    assert len(graph.nodes) == 5
    assert len(graph.edges) == 2

    # 2. STALE status update persists across replicas and filters outgoing edges
    store.update_node_status("proc_restart_db", NodeStatus.STALE)
    replica.refresh_from_db()
    assert replica.get_node("proc_restart_db").status == NodeStatus.STALE
    active_targets = [e.target_node_id for e in replica.get_outgoing_edges("proc_detect_db_spike", active_only=True)]
    assert active_targets == ["proc_throttle_ingress"]

    # 3. H_rejected persistence & GraphMutationProposal upsert
    store.add_rejection(
        RejectionRecord(
            signature="sig-bad-cpu-50",
            proposal_id="prop-rejected-1",
            reason="Broke normal-load regression",
        )
    )
    assert replica.is_rejected("sig-bad-cpu-50") is True
    assert replica.is_rejected("sig-unknown") is False

    prop = GraphMutationProposal(
        proposal_id="prop-pg-1",
        mutation_type=MutationType.UPDATE_CONDITION,
        source_node_id="proc_detect_db_spike",
        target_node_id="proc_throttle_ingress",
        payload={"condition_expr": "telemetry.db_cpu > 88 and telemetry.ingress_rps > 5000"},
        status=ProposalStatus.PENDING_APPROVAL,
    )
    store.save_proposal(prop)
    loaded_prop = replica.get_proposal("prop-pg-1")
    assert loaded_prop is not None and loaded_prop.status == ProposalStatus.PENDING_APPROVAL

    # 4. End-to-end deterministic 0-LLM runtime execution backed by PostgresGraphStore
    registry = AdapterRegistry()
    policy = PolicyEngine(hmac_secret="pg-test-secret")
    runtime = OnlineInferenceRuntime(store=store, registry=registry, policy=policy, solver=StubSolverClient())
    ctx = IncidentContext(
        incident_id="inc-pg-40",
        root_service="orders-db",
        active_node_id="proc_detect_db_spike",
        telemetry={"db_cpu": 95, "ingress_rps": 7500, "error_rate": 0.02},
    )
    tok = policy.sign_node_auth(ctx.incident_id, "proc_throttle_ingress")
    out = runtime.step(
        ctx,
        auth_tokens={"proc_throttle_ingress": tok},
        action_params={"namespace": "production", "deployment": "api-gateway", "rps_limit": 1200},
    )
    assert out.status == IncidentStatus.RESOLVED
    assert out.llm_calls == 0
    trajs = replica.get_trajectories("inc-pg-40")
    assert len(trajs) == 1 and trajs[0].policy_decision == "ALLOW"


def test_tc41_bitemporal_topology_advisory_adapter_point_in_time_and_readonly_isolation():
    topo = TemporalTopologyAdvisoryAdapter()

    # Record bi-temporal topology:
    # Jan 1: frontend -> checkout -> legacy-redis
    # Jan 10: checkout migrates off legacy-redis to valkey-cart
    topo.record_dependency("frontend", "checkout", valid_from="2026-01-01T00:00:00Z")
    topo.record_dependency("checkout", "legacy-redis", valid_from="2026-01-01T00:00:00Z")
    topo.invalidate_dependency("checkout", "legacy-redis", valid_to="2026-01-10T00:00:00Z")
    topo.record_dependency("checkout", "valkey-cart", valid_from="2026-01-10T00:00:00Z")

    topo.record_change(
        "valkey-cart",
        "config_change",
        "Enabled ACL requirepass on valkey-cart",
        commit_sha="abc1234",
        occurred_at="2026-01-15T10:30:00Z",
    )
    topo.record_incident(
        "inc-hist-1",
        "valkey-cart",
        "auth_disruption",
        "Stale client credentials after ACL rotation",
        "Rotated secret and restarted checkout pods",
        occurred_at="2026-01-12T08:00:00Z",
    )

    registry = AdapterRegistry(topology_advisory=topo, live_only=True)

    # 1. All topology advisory tools MUST be strictly read_only=True
    for h in ("topo.service_blast_radius", "topo.recent_changes", "topo.past_incidents"):
        assert registry.is_registered(h)
        assert registry.is_read_only(h) is True

    # 2. Point-in-time query on Jan 5 sees legacy-redis; Jan 15 sees valkey-cart
    jan5 = registry.execute(
        "topo.service_blast_radius",
        {"service": "frontend", "as_of": "2026-01-05T12:00:00Z", "max_hops": 2},
    )
    assert jan5["advisory_only"] is True
    assert "legacy-redis" in jan5["downstream_dependencies"]
    assert "valkey-cart" not in jan5["downstream_dependencies"]

    jan15 = registry.execute(
        "topo.service_blast_radius",
        {"service": "frontend", "as_of": "2026-01-15T12:00:00Z", "max_hops": 2},
    )
    assert "valkey-cart" in jan15["downstream_dependencies"]
    assert "legacy-redis" not in jan15["downstream_dependencies"]

    # 3. Recent changes & past incidents traverse active 2-hop dependencies cleanly
    changes = registry.execute(
        "topo.recent_changes",
        {"service": "frontend", "as_of": "2026-01-15T12:00:00Z", "window_hours": 24},
    )
    assert len(changes["changes"]) == 1
    assert changes["changes"][0]["service"] == "valkey-cart"
    assert changes["changes"][0]["commit_sha"] == "abc1234"

    past = registry.execute("topo.past_incidents", {"service": "checkout", "limit": 5})
    assert len(past["incidents"]) == 1
    assert past["incidents"][0]["incident_id"] == "inc-hist-1"
