from opspg.engine.correlator import AlertCorrelator
from opspg.engine.runtime import OnlineInferenceRuntime
from opspg.evolution.approval import approve_mutation
from opspg.evolution.refiner import OfflineRefiner
from opspg.evolution.sandbox import RegressionCase, ReplaySandbox
from opspg.models.evolution import GraphMutationProposal, MutationType
from opspg.models.incident import Alert, IncidentStatus


def test_tc16_full_closed_loop_lifecycle(seeded_store, registry, policy):
    # 1. Correlate 10-alert storm
    correlator = AlertCorrelator()
    alerts = [
        Alert(alert_id="db-1", service="orders-db", alert_type="cpu_spike", telemetry={"db_cpu": 94, "error_rate": 0.05})
    ] + [
        Alert(alert_id=f"gw-{i}", service="api-gateway", alert_type="http_502", telemetry={"ingress_rps": 5500})
        for i in range(9)
    ]
    ctx = correlator.correlate(alerts)
    assert ctx.root_service == "orders-db"

    # 2. Execute deterministic remediation with signed auth
    runtime = OnlineInferenceRuntime(seeded_store, registry, policy)
    token = policy.sign_node_auth(ctx.incident_id, "proc_throttle_ingress")
    ctx = runtime.step(
        ctx,
        auth_tokens={"proc_throttle_ingress": token},
        action_params={"namespace": "production", "deployment": "api-gateway", "rps_limit": 2000},
    )
    assert ctx.status == IncidentStatus.RESOLVED
    assert len(seeded_store.get_trajectories(ctx.incident_id)) == 1

    # 3. Offline evolution improves threshold from >90 to >85, validated in sandbox, gated by human
    sandbox = ReplaySandbox(seeded_store)
    refiner = OfflineRefiner(seeded_store, sandbox)
    prop = GraphMutationProposal(
        proposal_id="prop-e2e-1",
        mutation_type=MutationType.UPDATE_CONDITION,
        source_node_id="proc_detect_db_spike",
        target_node_id="proc_throttle_ingress",
        payload={"condition_expr": "telemetry.db_cpu > 85 and telemetry.ingress_rps > 5000"},
    )
    corpus = [
        RegressionCase("safe_load", "proc_detect_db_spike", {"db_cpu": 70, "ingress_rps": 5500}, None),
        RegressionCase("early_spike", "proc_detect_db_spike", {"db_cpu": 87, "ingress_rps": 5500}, "proc_throttle_ingress"),
    ]
    assert refiner.submit_proposal(prop, corpus).passed
    assert approve_mutation(seeded_store, "prop-e2e-1", approver_id="subhojit")
    assert seeded_store.version == 2
