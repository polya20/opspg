from opspg.engine.correlator import AlertCorrelator
from opspg.engine.runtime import OnlineInferenceRuntime
from opspg.engine.subgraph import estimate_tokens, extract_2_hop_subgraph
from opspg.models.graph import ActionType, Edge, EdgeAttributes, Node, NodeStatus
from opspg.models.incident import Alert, IncidentContext, IncidentStatus
from opspg.store.sqlite_store import SQLiteGraphStore


def test_tc01_deterministic_fast_path(seeded_store, registry, policy, stub_solver):
    runtime = OnlineInferenceRuntime(seeded_store, registry, policy, solver=stub_solver)
    ctx = IncidentContext(
        incident_id="inc-tc01",
        root_service="orders-db",
        active_node_id="proc_detect_db_spike",
        telemetry={"db_cpu": 95, "ingress_rps": 6200, "error_rate": 0.05},
    )
    token = policy.sign_node_auth(ctx.incident_id, "proc_throttle_ingress")
    result = runtime.step(
        ctx,
        auth_tokens={"proc_throttle_ingress": token},
        action_params={"namespace": "production", "deployment": "api-gateway", "rps_limit": 1500},
    )
    assert result.status == IncidentStatus.RESOLVED
    assert result.llm_calls == 0
    assert stub_solver.call_count == 0
    assert len(registry.k8s.calls) == 1


def test_tc02_two_hop_extraction_and_token_cap():
    store = SQLiteGraphStore(":memory:")
    for i in range(500):
        status = NodeStatus.STALE if i == 2 else NodeStatus.ACTIVE
        store.add_node(
            Node(
                id=f"N_{i}",
                name=f"Node {i}",
                action_type=ActionType.DIAGNOSTIC,
                status=status,
                sdk_handler="k8s.get_pods",
                input_schema_ref="GetPodsInput",
            )
        )
    # Connect N_0 -> N_1..N_10 (hop 1) and N_1 -> N_11..N_40 (hop 2) and N_11 -> N_100 (hop 3)
    for i in range(1, 11):
        store.add_edge(
            Edge(
                source_node_id="N_0",
                target_node_id=f"N_{i}",
                priority=100 - i,
                attributes=EdgeAttributes(guidance="Verbose guidance " * 20, pitfalls="Pitfall " * 15),
            )
        )
    for i in range(11, 41):
        store.add_edge(
            Edge(
                source_node_id="N_1",
                target_node_id=f"N_{i}",
                priority=50 - i,
                attributes=EdgeAttributes(guidance="Second hop guidance " * 20, pitfalls="Pitfall " * 15),
            )
        )
    store.add_edge(
        Edge(
            source_node_id="N_11",
            target_node_id="N_100",
            attributes=EdgeAttributes(guidance="Hop 3 should never appear"),
        )
    )

    pg, serialized = extract_2_hop_subgraph(store, "N_0", max_tokens=1500)
    assert estimate_tokens(serialized) <= 1500
    assert "N_100" not in pg.nodes  # 3-hop excluded
    assert "N_2" not in pg.nodes    # STALE excluded


def test_tc03_alert_storm_correlation():
    correlator = AlertCorrelator()
    alerts = [
        Alert(alert_id="a-db", service="orders-db", alert_type="db_cpu_high", telemetry={"db_cpu": 96})
    ] + [
        Alert(alert_id=f"a-gw-{i}", service="api-gateway", alert_type="http_502", telemetry={"ingress_rps": 6000})
        for i in range(14)
    ]
    ctx = correlator.correlate(alerts)
    assert len(ctx.alerts) == 15
    assert ctx.root_service == "orders-db"
    assert ctx.active_node_id == "proc_detect_db_spike"


def test_tc04_over_constrained_dead_end_fallback(seeded_store, registry, policy, stub_solver):
    runtime = OnlineInferenceRuntime(seeded_store, registry, policy, solver=stub_solver)
    ctx = IncidentContext(
        incident_id="inc-tc04",
        root_service="orders-db",
        active_node_id="proc_detect_db_spike",
        telemetry={"db_cpu": 72, "ingress_rps": 1000},
    )
    result = runtime.step(ctx)
    assert result.status == IncidentStatus.ESCALATED
    assert result.mutations_executed == 0
    assert "EXPLORATION" in (result.escalation_reason or "")
