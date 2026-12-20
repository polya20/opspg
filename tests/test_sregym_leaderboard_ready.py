from __future__ import annotations

import json
from pathlib import Path
import httpx
import pytest

from opspg.engine.runtime import CircuitBreakerTrippedError, OnlineInferenceRuntime
from opspg.engine.solver import StubSolverClient
from opspg.execution.adapters.k8s_live import InMemoryClusterBackend, LiveK8sAdapter
from opspg.execution.policy import PolicyEngine, PolicyViolationError
from opspg.execution.registry import AdapterRegistry
from opspg.ingestion.bootstrap import load_baseline_graph
from opspg.models.incident import DiagnosisReport, ExplorationAction, IncidentContext, IncidentStatus
from opspg.sregym.conductor_bridge import SREGymConductorBridge
from opspg.sregym.runner import SREGymAgent, SREGymIncidentSpec
from opspg.sregym.sregym_driver import run_conductor_session
from opspg.sregym.triage import DeterministicTriageCollector
from opspg.store.sqlite_store import SQLiteGraphStore

K8S_BASELINE = Path(__file__).resolve().parents[1] / "baselines" / "k8s_sre_graph.yaml"


def _make_rich_sregym_cluster() -> InMemoryClusterBackend:
    return InMemoryClusterBackend(
        resources={
            ("otel-demo", "Pod", "cart-pod-1"): {
                "status": {
                    "phase": "Running",
                    "restarts": 5,
                    "reason": "OOMKilled",
                }
            },
            ("otel-demo", "Deployment", "cart"): {
                "spec": {
                    "replicas": 2,
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "cart",
                                    "image": "otel/cart:1.0",
                                    "resources": {"limits": {"memory": "64Mi"}},
                                }
                            ]
                        }
                    },
                }
            },
            ("otel-demo", "StatefulSet", "redis-cart"): {
                "spec": {
                    "replicas": 1,
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "redis-cart",
                                    "image": "redis:7.2",
                                    "securityContext": {"runAsUser": 99999},
                                }
                            ]
                        }
                    },
                }
            },
            ("otel-demo", "Service", "cart-svc"): {
                "spec": {
                    "selector": {"app": "wrong-label"},
                    "internalTrafficPolicy": "Local",
                    "ports": [{"port": 8080, "targetPort": 9999, "protocol": "TCP"}],
                }
            },
            ("otel-demo", "Endpoints", "cart-svc"): {
                "subsets": []
            },
            ("otel-demo", "NetworkPolicy", "deny-cart-ingress"): {
                "spec": {
                    "podSelector": {"matchLabels": {"app": "cart"}},
                    "ingress": [],
                }
            },
            ("otel-demo", "Ingress", "shop-ingress"): {
                "metadata": {"annotations": {"nginx.ingress.kubernetes.io/proxy-read-timeout": "1"}},
                "spec": {"defaultBackend": {"service": {"name": "wrong-svc", "port": {"number": 80}}}},
            },
            ("otel-demo", "PersistentVolumeClaim", "redis-data"): {
                "status": {"phase": "Pending"},
                "spec": {"storageClassName": "bad-class", "resources": {"requests": {"storage": "1Gi"}}},
            },
            ("otel-demo", "Role", "operator-role"): {
                "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]
            },
            ("_cluster", "MutatingWebhookConfiguration", "limit-clobber-webhook"): {
                "webhooks": [
                    {
                        "name": "clobber.limits.sregym.io",
                        "failurePolicy": "Fail",
                        "timeoutSeconds": 30,
                    }
                ]
            },
        },
        events=[
            {
                "namespace": "otel-demo",
                "type": "Warning",
                "reason": "OOMKilled",
                "involved_object": "cart-pod-1",
                "message": "Container cart exceeded 64Mi memory limit",
            }
        ],
        pod_logs={
            ("otel-demo", "cart-pod-1"): "FATAL out of memory allocating buffer\nKilled (exit code 137)"
        },
    )


def test_tc25_zero_llm_deterministic_preflight_triage():
    backend = _make_rich_sregym_cluster()
    registry = AdapterRegistry(live_k8s=LiveK8sAdapter(backend=backend))
    collector = DeterministicTriageCollector(registry=registry, max_digest_tokens=1200)

    digest = collector.collect("otel-demo")
    assert digest.estimated_tokens <= 1200
    assert len(digest.unhealthy_pods) == 1
    assert digest.unhealthy_pods[0]["name"] == "cart-pod-1"
    assert "cart-pod-1" in digest.pod_error_logs
    assert "cart-svc" in digest.empty_endpoint_services
    assert "redis-data" in digest.pending_pvcs
    assert "deny-cart-ingress" in digest.network_policies
    assert len(digest.admission_webhooks) == 1
    assert digest.admission_webhooks[0]["config_name"] == "limit-clobber-webhook"
    assert digest.derived_telemetry["oom_killed"] is True
    assert digest.derived_telemetry["empty_endpoint_count"] == 1
    assert digest.derived_telemetry["pending_pvc_count"] == 1


def test_tc26_full_typed_k8s_resource_mutations_and_snapshot_rollback():
    backend = _make_rich_sregym_cluster()
    adapter = LiveK8sAdapter(backend=backend)
    registry = AdapterRegistry(live_k8s=adapter)

    # Service selector & internalTrafficPolicy fix
    svc_res = registry.execute(
        "k8s.patch_service",
        {
            "namespace": "otel-demo",
            "name": "cart-svc",
            "selector": {"app": "cart"},
            "internal_traffic_policy": "Cluster",
            "ports": [{"port": 8080, "target_port": 8080}],
        },
    )
    assert backend.resources[("otel-demo", "Service", "cart-svc")]["spec"]["selector"] == {"app": "cart"}
    assert backend.resources[("otel-demo", "Service", "cart-svc")]["spec"]["internalTrafficPolicy"] == "Cluster"
    # Rollback Service via snapshot
    registry.execute("k8s.restore_snapshot", {"namespace": "otel-demo", "snapshot_id": svc_res["snapshot_id"]})
    assert backend.resources[("otel-demo", "Service", "cart-svc")]["spec"]["selector"] == {"app": "wrong-label"}

    # NetworkPolicy delete + snapshot restore
    np_res = registry.execute(
        "k8s.patch_network_policy",
        {"namespace": "otel-demo", "name": "deny-cart-ingress", "delete_policy": True},
    )
    assert ("otel-demo", "NetworkPolicy", "deny-cart-ingress") not in backend.resources
    registry.execute("k8s.restore_snapshot", {"namespace": "otel-demo", "snapshot_id": np_res["snapshot_id"]})
    assert ("otel-demo", "NetworkPolicy", "deny-cart-ingress") in backend.resources

    # StatefulSet, Ingress, PVC, RBAC Role (least privilege), and Admission Webhook
    registry.execute(
        "k8s.patch_statefulset",
        {
            "namespace": "otel-demo",
            "statefulset": "redis-cart",
            "security_context": {"run_as_user": 1000, "run_as_non_root": True},
        },
    )
    assert backend.resources[("otel-demo", "StatefulSet", "redis-cart")]["spec"]["template"]["spec"]["containers"][0]["securityContext"]["runAsUser"] == 1000

    registry.execute(
        "k8s.patch_ingress",
        {"namespace": "otel-demo", "name": "shop-ingress", "backend_service": "cart-svc", "backend_port": 8080},
    )
    assert backend.resources[("otel-demo", "Ingress", "shop-ingress")]["spec"]["defaultBackend"]["service"]["name"] == "cart-svc"

    registry.execute(
        "k8s.patch_pvc",
        {"namespace": "otel-demo", "name": "redis-data", "storage_request": "10Gi", "storage_class_name": "standard"},
    )
    assert backend.resources[("otel-demo", "PersistentVolumeClaim", "redis-data")]["spec"]["storageClassName"] == "standard"

    registry.execute(
        "k8s.patch_rbac_role",
        {
            "namespace": "otel-demo",
            "name": "operator-role",
            "rules": [{"api_groups": [""], "resources": ["pods", "configmaps"], "verbs": ["get", "list", "watch"]}],
        },
    )
    assert len(backend.resources[("otel-demo", "Role", "operator-role")]["rules"][0]["verbs"]) == 3

    registry.execute(
        "k8s.patch_webhook",
        {
            "kind": "MutatingWebhookConfiguration",
            "name": "limit-clobber-webhook",
            "webhook_name": "clobber.limits.sregym.io",
            "timeout_seconds": 5,
            "failure_policy": "Ignore",
        },
    )
    assert backend.resources[("_cluster", "MutatingWebhookConfiguration", "limit-clobber-webhook")]["webhooks"][0]["failurePolicy"] == "Ignore"


def test_tc27_policy_blocks_unsafe_pass_rbac_wildcards_and_privileged_containers():
    policy = PolicyEngine(hmac_secret="test-secret")

    # Wildcard RBAC verbs blocked
    with pytest.raises(PolicyViolationError, match="Wildcard RBAC grant"):
        policy.check_scope(
            {
                "namespace": "otel-demo",
                "name": "operator-role",
                "rules": [{"api_groups": [""], "resources": ["pods"], "verbs": ["*"]}],
            }
        )

    # Wildcard RBAC resources blocked
    with pytest.raises(PolicyViolationError, match="Wildcard RBAC grant"):
        policy.check_scope(
            {
                "namespace": "otel-demo",
                "name": "operator-role",
                "rules": [{"api_groups": [""], "resources": ["*"], "verbs": ["get"]}],
            }
        )

    # Privileged container escalation blocked
    with pytest.raises(PolicyViolationError, match="Privileged container escalation"):
        policy.check_scope(
            {
                "namespace": "otel-demo",
                "deployment": "cart",
                "security_context": {"privileged": True},
            }
        )


def test_tc28_coordinated_two_step_remediation_and_circuit_breaker():
    store = SQLiteGraphStore(":memory:")
    load_baseline_graph(store, K8S_BASELINE)
    backend = _make_rich_sregym_cluster()
    registry = AdapterRegistry(live_k8s=LiveK8sAdapter(backend=backend))
    policy = PolicyEngine(hmac_secret="test-secret")

    # 2-step coordinated fix: remove clobbering webhook -> patch cart deployment limits
    solver = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_webhook",
                arguments={
                    "kind": "MutatingWebhookConfiguration",
                    "name": "limit-clobber-webhook",
                    "webhook_name": "clobber.limits.sregym.io",
                    "delete_webhook": True,
                },
                needs_followup=True,
                diagnosis=DiagnosisReport(
                    root_cause="MutatingWebhookConfiguration 'limit-clobber-webhook' overwrites cart memory limits to 64Mi",
                    faulty_component="limit-clobber-webhook",
                    fault_category="admission_webhook",
                    evidence=["OOMKilled at 64Mi", "clobber.limits.sregym.io active"],
                    confidence=0.97,
                ),
                reasoning="Step 1: remove clobbering admission webhook before raising deployment memory",
            ),
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_deployment",
                arguments={
                    "namespace": "otel-demo",
                    "deployment": "cart",
                    "limits": {"memory": "512Mi"},
                },
                needs_followup=False,
                reasoning="Step 2: raise cart memory limit to 512Mi",
            ),
        ]
    )
    runtime = OnlineInferenceRuntime(
        store,
        registry,
        policy,
        solver=solver,
        enable_exploration=True,
        auto_sign_exploration=True,
        max_mutations=2,
    )
    ctx = IncidentContext(
        incident_id="inc-tc28",
        root_service="cart",
        active_node_id="k8s_triage_entry",
        telemetry={"oom_killed": False, "crash_loop": False, "config_mismatch": False, "error_rate": 0.02},
    )
    res = runtime.step(ctx)
    assert res.status == IncidentStatus.RESOLVED
    assert res.mutations_executed == 2
    assert ("_cluster", "MutatingWebhookConfiguration", "limit-clobber-webhook") not in backend.resources
    assert backend.resources[("otel-demo", "Deployment", "cart")]["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] == "512Mi"

    # Attempting a 3rd mutation in the same incident trips CircuitBreakerTrippedError
    solver_extra = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="remediate",
                handler="k8s.rollout_restart",
                arguments={"namespace": "otel-demo", "deployment": "cart"},
            )
        ]
    )
    runtime.solver = solver_extra
    res.status = IncidentStatus.OPEN
    with pytest.raises(CircuitBreakerTrippedError):
        runtime.step(res)


def test_tc29_and_tc30_multi_layer_sregym_agent_and_submission_artifact(tmp_path: Path):
    store = SQLiteGraphStore(":memory:")
    load_baseline_graph(store, K8S_BASELINE)
    backend = _make_rich_sregym_cluster()
    registry = AdapterRegistry(live_k8s=LiveK8sAdapter(backend=backend))
    policy = PolicyEngine(hmac_secret="sregym-secret")

    # Preflight triage sees empty Endpoints + OOM + Webhook at 0 LLM calls;
    # solver immediately applies coordinated fix on Turn 1 & Turn 2!
    solver = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_service",
                arguments={
                    "namespace": "otel-demo",
                    "name": "cart-svc",
                    "selector": {"app": "cart"},
                    "internal_traffic_policy": "Cluster",
                },
                needs_followup=True,
                diagnosis=DiagnosisReport(
                    root_cause="cart-svc has wrong selector and NetworkPolicy blocks ingress",
                    faulty_component="cart-svc",
                    fault_category="network",
                    evidence=["empty_endpoint_services=['cart-svc']", "network_policies=['deny-cart-ingress']"],
                    confidence=0.95,
                ),
                reasoning="Fix cart-svc selector and internalTrafficPolicy",
            ),
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_network_policy",
                arguments={
                    "namespace": "otel-demo",
                    "name": "deny-cart-ingress",
                    "delete_policy": True,
                },
                needs_followup=False,
                reasoning="Remove broken deny-all NetworkPolicy",
            ),
        ]
    )
    agent = SREGymAgent(
        store=store,
        registry=registry,
        policy=policy,
        solver=solver,
        enable_preflight_triage=True,
    )

    result = agent.run_incident(
        SREGymIncidentSpec(
            problem_id="otel-cart-network-blackhole",
            namespace="otel-demo",
            root_service="cart",
            # Keep oom_killed=False override so this routes into Tier-1 exploration with preflight digest
            telemetry={"oom_killed": False, "error_rate": 0.02},
        )
    )
    assert result.e2e_success is True
    assert result.tier_used == "TIER_1_EXPLORATION"
    assert result.mutations_executed == 2
    assert result.llm_calls == 2
    assert "opspg.preflight_triage" in (solver.last_envelope or "")

    report = SREGymAgent.aggregate([result])
    bridge = SREGymConductorBridge(agent_name="OpsPG-v0.3", model_name="claude-sonnet-4")
    artifact_path = bridge.write_submission_artifact(
        tmp_path / "sregym_submission.json",
        report,
        store,
        suite_name="SREGym-Lite",
    )
    saved = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert saved["summary"]["e2e_rate_pct"] == 100.0
    assert "otel-cart-network-blackhole" in saved["trajectories"]
    md = bridge.format_leaderboard_markdown(report)
    assert "OpsPG-v0.3" in md
    assert "**100.0**" in md


def test_tc31_native_sregym_conductor_driver_diagnosis_and_mitigation_loop(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("OPSPG_TRAJECTORY_DIR", str(tmp_path))
    monkeypatch.setenv("PROBLEM_ID", "network_policy_block")

    state = {"stage": "diagnosis", "submitted": []}

    def conductor_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/get_app":
            return httpx.Response(
                200,
                json={
                    "app_name": "otel-demo",
                    "namespace": "otel-demo",
                    "namespaces": ["otel-demo"],
                    "descriptions": "OpenTelemetry demo shop",
                    "stages": ["diagnosis", "mitigation"],
                },
            )
        if request.url.path == "/status":
            return httpx.Response(200, json={"stage": state["stage"], "agent_remaining_seconds": 480.0})
        if request.url.path == "/submit":
            body = json.loads(request.content.decode())
            state["submitted"].append(body)
            if body.get("stage") == "diagnosis":
                state["stage"] = "mitigation"
                return httpx.Response(200, json={"status": "200", "message": "Diagnosis accepted", "stage": "diagnosis"})
            state["stage"] = "done"
            return httpx.Response(200, json={"status": "200", "message": "Mitigation accepted", "stage": "mitigation"})
        return httpx.Response(404)

    backend = _make_rich_sregym_cluster()
    solver = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_network_policy",
                arguments={"namespace": "otel-demo", "name": "deny-cart-ingress", "delete_policy": True},
                diagnosis=DiagnosisReport(
                    root_cause="NetworkPolicy deny-cart-ingress blocks all ingress to cart pods",
                    faulty_component="deny-cart-ingress",
                    fault_category="network",
                    evidence=["network_policies=['deny-cart-ingress']"],
                    confidence=0.98,
                ),
                reasoning="Remove broken NetworkPolicy blocking cart traffic",
            )
        ]
    )
    mock_conductor = httpx.Client(transport=httpx.MockTransport(conductor_handler))
    summary = run_conductor_session(
        conductor_url="http://conductor.local:8000",
        http_client=mock_conductor,
        cluster_backend=backend,
        solver=solver,
        poll_interval=0.01,
    )
    assert len(state["submitted"]) == 2
    assert state["submitted"][0]["stage"] == "diagnosis"
    assert "deny-cart-ingress" in state["submitted"][0]["solution"]
    assert state["submitted"][1]["stage"] == "mitigation"
    assert ("otel-demo", "NetworkPolicy", "deny-cart-ingress") not in backend.resources
    assert Path(summary["trajectory_file"]).exists()
