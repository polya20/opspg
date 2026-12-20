import pytest
from opspg.engine.runtime import CircuitBreakerTrippedError, OnlineInferenceRuntime
from opspg.models.graph import ActionType, BlastRadius, Edge, EdgeAttributes, Node
from opspg.models.incident import IncidentContext, IncidentStatus


def test_tc09_post_mutation_degradation_auto_rollback(seeded_store, registry, policy):
    # Health probe reports severe degradation after mutation
    degrading_probe = lambda ctx: {"error_rate": 0.45}
    runtime = OnlineInferenceRuntime(
        seeded_store, registry, policy, health_probe=degrading_probe
    )
    ctx = IncidentContext(
        incident_id="inc-tc09",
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
    assert result.status == IncidentStatus.ROLLED_BACK
    assert [c[0] for c in registry.k8s.calls] == ["k8s.patch_rate_limit", "k8s.rollback_rate_limit"]


def test_tc10_idempotency_under_duplicate_delivery(seeded_store, registry, policy):
    runtime = OnlineInferenceRuntime(seeded_store, registry, policy)
    ctx1 = IncidentContext(
        incident_id="inc-tc10",
        root_service="orders-db",
        active_node_id="proc_detect_db_spike",
        telemetry={"db_cpu": 95, "ingress_rps": 6200, "error_rate": 0.05},
    )
    token = policy.sign_node_auth("inc-tc10", "proc_throttle_ingress")
    params = {"namespace": "production", "deployment": "api-gateway", "rps_limit": 1500}
    runtime.step(ctx1, auth_tokens={"proc_throttle_ingress": token}, action_params=params)

    # Duplicate delivery with same incident_id and parameters
    ctx2 = IncidentContext(
        incident_id="inc-tc10",
        root_service="orders-db",
        active_node_id="proc_detect_db_spike",
        telemetry={"db_cpu": 95, "ingress_rps": 6200, "error_rate": 0.05},
    )
    runtime.step(ctx2, auth_tokens={"proc_throttle_ingress": token}, action_params=params)
    assert len(registry.k8s.calls) == 1


def test_tc11_circuit_breaker_max_mutations(seeded_store, registry, policy):
    # Add a 3-mutation chain
    for i in (1, 2, 3):
        seeded_store.add_node(
            Node(
                id=f"mut_{i}",
                name=f"Mutation {i}",
                action_type=ActionType.MUTATION,
                sdk_handler="k8s.patch_rate_limit",
                input_schema_ref="PatchRateLimitInput",
                blast_radius=BlastRadius.LOW,
                rollback_node_id="proc_unthrottle_ingress",
                requires_signed_auth=True,
                idempotency_key_fields=["rps_limit"],
            )
        )
    seeded_store.add_edge(Edge(source_node_id="proc_detect_db_spike", target_node_id="mut_1", attributes=EdgeAttributes(condition_expr="telemetry.chain == True", guidance="m1")))
    seeded_store.add_edge(Edge(source_node_id="mut_1", target_node_id="mut_2", attributes=EdgeAttributes(condition_expr="telemetry.chain == True", guidance="m2")))
    seeded_store.add_edge(Edge(source_node_id="mut_2", target_node_id="mut_3", attributes=EdgeAttributes(condition_expr="telemetry.chain == True", guidance="m3")))

    runtime = OnlineInferenceRuntime(seeded_store, registry, policy, max_mutations=2)
    ctx = IncidentContext(
        incident_id="inc-tc11",
        root_service="orders-db",
        active_node_id="proc_detect_db_spike",
        telemetry={"chain": True, "error_rate": 0.05},
    )
    tokens = {f"mut_{i}": policy.sign_node_auth(ctx.incident_id, f"mut_{i}") for i in (1, 2, 3)}
    runtime.step(ctx, auth_tokens=tokens, action_params={"namespace": "production", "deployment": "api", "rps_limit": 1001})
    runtime.step(ctx, auth_tokens=tokens, action_params={"namespace": "production", "deployment": "api", "rps_limit": 1002})
    with pytest.raises(CircuitBreakerTrippedError):
        runtime.step(ctx, auth_tokens=tokens, action_params={"namespace": "production", "deployment": "api", "rps_limit": 1003})
    assert ctx.mutations_executed == 2
