from __future__ import annotations

import json
import time
from pathlib import Path
import httpx
import pytest

from opspg.engine.runtime import CircuitBreakerTrippedError, OnlineInferenceRuntime
from opspg.engine.solver import StubSolverClient
from opspg.execution.adapters.k8s_live import InMemoryClusterBackend, LiveK8sAdapter
from opspg.execution.adapters.observability import ObservabilityAdapter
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

    state = {"stage": "diagnosis", "submitted": [], "policy_present_at_diagnosis": None}

    backend = _make_rich_sregym_cluster()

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
                # Strict stage separation: cluster MUST NOT have been mutated yet during diagnosis!
                state["policy_present_at_diagnosis"] = (
                    ("otel-demo", "NetworkPolicy", "deny-cart-ingress") in backend.resources
                )
                state["stage"] = "mitigation"
                return httpx.Response(200, json={"status": "200", "message": "Diagnosis accepted", "stage": "diagnosis"})
            state["stage"] = "done"
            return httpx.Response(200, json={"status": "200", "message": "Mitigation accepted", "stage": "mitigation"})
        return httpx.Response(404)

    solver = StubSolverClient(
        exploration_plan=[
            # Stage 1 (diagnosis): strictly read-only diagnosis
            ExplorationAction(
                action="diagnose",
                diagnosis=DiagnosisReport(
                    root_cause="NetworkPolicy deny-cart-ingress blocks all ingress to cart pods",
                    faulty_component="deny-cart-ingress",
                    fault_category="network",
                    evidence=["network_policies=['deny-cart-ingress']"],
                    confidence=0.98,
                ),
                reasoning="Submit read-only root-cause diagnosis first",
            ),
            # Stage 2 (mitigation): apply typed remediation only after entering mitigation stage
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_network_policy",
                arguments={"namespace": "otel-demo", "name": "deny-cart-ingress", "delete_policy": True},
                reasoning="Remove broken NetworkPolicy blocking cart traffic",
            ),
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
    assert state["policy_present_at_diagnosis"] is True
    assert "deny-cart-ingress" in state["submitted"][0]["solution"]
    assert state["submitted"][1]["stage"] == "mitigation"
    assert ("otel-demo", "NetworkPolicy", "deny-cart-ingress") not in backend.resources
    assert Path(summary["trajectory_file"]).exists()


def test_tc32_v04_clean_manifests_clusterrole_cronjob_finalizers_and_env_remove():
    backend = InMemoryClusterBackend(
        resources={
            ("astronomy-shop", "Deployment", "frontend-proxy"): {
                "metadata": {
                    "name": "frontend-proxy",
                    "managedFields": [{"manager": "kubectl-patch", "fieldsV1": {"huge": "x" * 5000}}],
                    "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "huge-json"},
                },
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "frontend-proxy",
                                    "env": [
                                        {"name": "FRONTEND_HOST", "value": "bad-shadow"},
                                        {"name": "FRONTEND_PORT", "value": "8080"},
                                    ],
                                }
                            ]
                        }
                    }
                },
            },
            ("_cluster", "ClusterRole", "configmap-cleanup-controller"): {
                "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}]
            },
            ("hotel-reservation", "ConfigMap", "reservation-cleanup-token"): {
                "metadata": {"finalizers": ["cleanup.sregym.io/hold"], "deletionTimestamp": "2026-12-20T19:00:00Z"},
                "data": {"token": "abc"},
            },
            ("hotel-reservation", "CronJob", "nightly-report"): {
                "spec": {
                    "jobTemplate": {
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "report-job", "image": "busybox"},
                                        {"name": "metrics-sidecar", "image": "envoy:latest"},
                                    ]
                                }
                            }
                        }
                    }
                }
            },
        }
    )
    adapter = LiveK8sAdapter(backend=backend)
    registry = AdapterRegistry(live_k8s=adapter, live_only=True)

    # 1. managedFields & last-applied-configuration stripped cleanly
    desc = registry.execute(
        "k8s.describe_resource",
        {"namespace": "astronomy-shop", "kind": "Deployment", "name": "frontend-proxy"},
    )
    assert "managedFields" not in desc["manifest"]["metadata"]
    assert "kubectl.kubernetes.io/last-applied-configuration" not in desc["manifest"]["metadata"]["annotations"]

    # 2. env_remove strips shadowed FRONTEND_HOST while preserving FRONTEND_PORT
    registry.execute(
        "k8s.patch_deployment",
        {
            "namespace": "astronomy-shop",
            "deployment": "frontend-proxy",
            "env_remove": ["FRONTEND_HOST"],
        },
    )
    env_after = backend.resources[("astronomy-shop", "Deployment", "frontend-proxy")]["spec"]["template"]["spec"]["containers"][0]["env"]
    assert [e["name"] for e in env_after] == ["FRONTEND_PORT"]

    # 3. ClusterRole least-privilege patch + clear_finalizers
    registry.execute(
        "k8s.patch_cluster_role",
        {
            "name": "configmap-cleanup-controller",
            "rules": [{"api_groups": [""], "resources": ["configmaps", "configmaps/finalizers"], "verbs": ["get", "list", "patch", "update"]}],
        },
    )
    assert "patch" in backend.resources[("_cluster", "ClusterRole", "configmap-cleanup-controller")]["rules"][0]["verbs"]

    registry.execute(
        "k8s.clear_finalizers",
        {"namespace": "hotel-reservation", "kind": "ConfigMap", "name": "reservation-cleanup-token"},
    )
    assert backend.resources[("hotel-reservation", "ConfigMap", "reservation-cleanup-token")]["metadata"]["finalizers"] == []

    # 4. CronJob sidecar converted to native initContainer with restartPolicy=Always
    registry.execute(
        "k8s.patch_cronjob",
        {
            "namespace": "hotel-reservation",
            "name": "nightly-report",
            "convert_sidecar_to_native_init": "metrics-sidecar",
        },
    )
    cj_pod = backend.resources[("hotel-reservation", "CronJob", "nightly-report")]["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    assert [c["name"] for c in cj_pod["containers"]] == ["report-job"]
    assert cj_pod["initContainers"][0]["name"] == "metrics-sidecar"
    assert cj_pod["initContainers"][0]["restartPolicy"] == "Always"


def test_tc33_k8s_service_proxy_observability_and_deadline_guard():
    proxy_calls = []

    def fake_k8s_proxy(namespace: str, service: str, port: int, path: str, params):
        proxy_calls.append((namespace, service, port, path, params))
        return {"status": "success", "data": {"result": [{"metric": {"pod": "envoy-1"}, "value": [1, "0.99"]}]}}

    obs = ObservabilityAdapter(k8s_proxy_fn=fake_k8s_proxy, observe_namespace="observe")
    registry = AdapterRegistry(observability=obs, live_only=True)
    res = registry.execute("obs.prom_query", {"query": "rate(container_cpu_usage_seconds_total[1m])"})
    assert res["result_count"] == 1
    assert proxy_calls[0][:4] == ("observe", "prometheus-server", 80, "api/v1/query")

    # Deadline guard stops probing immediately when deadline_monotonic is already reached
    store = SQLiteGraphStore(":memory:")
    load_baseline_graph(store, K8S_BASELINE)
    policy = PolicyEngine(hmac_secret="test-secret")
    solver = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="probe",
                handler="obs.prom_query",
                arguments={"query": "up"},
                diagnosis=DiagnosisReport(
                    root_cause="Envoy CPU saturation from regex filter",
                    faulty_component="frontend-proxy",
                    fault_category="cpu_saturation",
                    evidence=["cpu=0.99"],
                    confidence=0.88,
                ),
                reasoning="Wanted to probe again but hit deadline",
            )
        ]
    )
    runtime = OnlineInferenceRuntime(
        store,
        registry,
        policy,
        solver=solver,
        enable_exploration=True,
        deadline_monotonic=time.monotonic() - 1.0,
    )
    ctx = IncidentContext(
        incident_id="inc-tc33",
        root_service="frontend-proxy",
        active_node_id="k8s_triage_entry",
        telemetry={"oom_killed": False, "crash_loop": False, "config_mismatch": False, "error_rate": 0.0},
    )
    out = runtime.step(ctx)
    assert out.status == IncidentStatus.ESCALATED
    assert "DEADLINE_REACHED" in (out.escalation_reason or "")
    assert out.diagnosis is not None
    assert "DEADLINE_NOTICE" in (solver.last_envelope or "")


def test_tc34_v05_replace_dedup_env_node_selector_init_container_ports_cronjob_and_quota():
    backend = InMemoryClusterBackend(
        resources={
            ("astronomy-shop", "Deployment", "frontend-proxy"): {
                "metadata": {"name": "frontend-proxy", "resourceVersion": "42"},
                "spec": {
                    "replicas": 1,
                    "template": {
                        "spec": {
                            "nodeSelector": {"kubernetes.io/hostname": "extra-node"},
                            "initContainers": [
                                {"name": "hang-init", "image": "busybox", "command": ["sleep", "99999"]},
                                {"name": "keep-init", "image": "busybox"},
                            ],
                            "containers": [
                                {
                                    "name": "frontend-proxy",
                                    "image": "envoy:1.28",
                                    "ports": [{"name": "http", "containerPort": 9999, "protocol": "TCP"}],
                                    "env": [
                                        {"name": "FRONTEND_HOST", "value": "frontend"},
                                        {"name": "FRONTEND_HOST", "value": "frontend-v1"},
                                        {"name": "FRONTEND_PORT", "value": "8080"},
                                    ],
                                }
                            ],
                        }
                    },
                },
            },
            ("hotel-reservation", "CronJob", "audit-log-archiver"): {
                "metadata": {"name": "audit-log-archiver", "resourceVersion": "7"},
                "spec": {
                    "jobTemplate": {
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "archiver", "image": "busybox"},
                                        {"name": "fluent-bit-sidecar", "image": "fluent/fluent-bit:2.2"},
                                    ]
                                }
                            }
                        }
                    }
                },
            },
            ("hotel-reservation", "ResourceQuota", "mem-quota"): {
                "metadata": {"name": "mem-quota", "resourceVersion": "3"},
                "spec": {"hard": {"limits.memory": "128Mi", "requests.memory": "64Mi"}},
            },
        }
    )
    adapter = LiveK8sAdapter(backend=backend)
    registry = AdapterRegistry(live_k8s=adapter, live_only=True)

    # 1. Deduplicate shadowed env, clear unschedulable nodeSelector, remove hang-init, and fix container port
    dep_res = registry.execute(
        "k8s.patch_deployment",
        {
            "namespace": "astronomy-shop",
            "deployment": "frontend-proxy",
            "env_updates": {"FRONTEND_HOST": "frontend"},
            "node_selector": {},
            "remove_init_container": "hang-init",
            "container_ports": [8080],
        },
    )
    dep = backend.resources[("astronomy-shop", "Deployment", "frontend-proxy")]
    pod_spec = dep["spec"]["template"]["spec"]
    assert "nodeSelector" not in pod_spec
    assert [c["name"] for c in pod_spec["initContainers"]] == ["keep-init"]
    env = pod_spec["containers"][0]["env"]
    assert [e for e in env if e["name"] == "FRONTEND_HOST"] == [{"name": "FRONTEND_HOST", "value": "frontend"}]
    assert len(env) == 2
    assert pod_spec["containers"][0]["ports"] == [{"name": "http", "containerPort": 8080, "protocol": "TCP"}]
    assert "replace" in backend.patch_history[-1]

    # Snapshot rollback restores Deployment cleanly via replace_resource
    registry.execute("k8s.restore_snapshot", {"namespace": "astronomy-shop", "snapshot_id": dep_res["snapshot_id"]})
    restored_spec = backend.resources[("astronomy-shop", "Deployment", "frontend-proxy")]["spec"]["template"]["spec"]
    assert restored_spec["nodeSelector"] == {"kubernetes.io/hostname": "extra-node"}
    assert len(restored_spec["initContainers"]) == 2

    # 2. CronJob sidecar conversion uses full replace (no duplicate container names)
    registry.execute(
        "k8s.patch_cronjob",
        {
            "namespace": "hotel-reservation",
            "name": "audit-log-archiver",
            "convert_sidecar_to_native_init": "fluent-bit-sidecar",
        },
    )
    cj_pod = backend.resources[("hotel-reservation", "CronJob", "audit-log-archiver")]["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    assert [c["name"] for c in cj_pod["containers"]] == ["archiver"]
    assert cj_pod["initContainers"][0]["name"] == "fluent-bit-sidecar"
    assert cj_pod["initContainers"][0]["restartPolicy"] == "Always"
    assert "replace" in backend.patch_history[-1]

    # 3. ResourceQuota patch & snapshot restore
    q_res = registry.execute(
        "k8s.patch_resource_quota",
        {
            "namespace": "hotel-reservation",
            "name": "mem-quota",
            "hard_limits": {"limits.memory": "4Gi", "requests.memory": "2Gi"},
        },
    )
    assert backend.resources[("hotel-reservation", "ResourceQuota", "mem-quota")]["spec"]["hard"]["limits.memory"] == "4Gi"
    registry.execute("k8s.restore_snapshot", {"namespace": "hotel-reservation", "snapshot_id": q_res["snapshot_id"]})
    assert backend.resources[("hotel-reservation", "ResourceQuota", "mem-quota")]["spec"]["hard"]["limits.memory"] == "128Mi"


def test_tc35_kube_system_readonly_probe_allowed_mutations_blocked_and_remediate_error_recovers():
    store = SQLiteGraphStore(":memory:")
    load_baseline_graph(store, K8S_BASELINE)
    backend = InMemoryClusterBackend(
        resources={
            ("kube-system", "Service", "kube-dns"): {"spec": {"clusterIP": "10.96.0.10"}},
            ("social-network", "ConfigMap", "nginx-conf"): {"data": {"resolver": "bad-dns"}},
        }
    )
    registry = AdapterRegistry(live_k8s=LiveK8sAdapter(backend=backend), live_only=True)
    policy = PolicyEngine(hmac_secret="test-secret")

    # 1. Read-only probe on kube-system succeeds, recoverable remediation error feeds observation back instead of crashing
    solver = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="probe",
                handler="k8s.list_resources",
                arguments={"namespace": "kube-system", "kind": "Service"},
                reasoning="Inspect kube-dns in kube-system (read-only)",
            ),
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_configmap",
                arguments={"namespace": "social-network", "name": "nonexistent-cm", "data_updates": {"k": "v"}},
                reasoning="Try patching wrong ConfigMap name (recoverable K8s error)",
            ),
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_configmap",
                arguments={"namespace": "social-network", "name": "nginx-conf", "data_updates": {"resolver": "10.96.0.10"}},
                diagnosis=DiagnosisReport(
                    root_cause="nginx-conf resolver pointed to bad-dns instead of kube-dns",
                    faulty_component="nginx-conf",
                    fault_category="dns",
                    evidence=["kube-dns clusterIP=10.96.0.10"],
                    confidence=0.96,
                ),
                reasoning="Recover from error and patch actual nginx-conf",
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
        incident_id="inc-tc35a",
        root_service="nginx-thrift",
        active_node_id="k8s_triage_entry",
        telemetry={"oom_killed": False, "crash_loop": False, "config_mismatch": False, "error_rate": 0.0},
    )
    res = runtime.step(ctx)
    assert res.status == IncidentStatus.RESOLVED
    assert res.mutations_executed == 1
    assert any("KeyError" in str(obs.get("output", {}).get("error", "")) for obs in res.observations)
    assert backend.resources[("social-network", "ConfigMap", "nginx-conf")]["data"]["resolver"] == "10.96.0.10"

    # 2. Mutations on kube-system are STILL hard-blocked by PolicyEngine
    bad_mut_solver = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="remediate",
                handler="k8s.patch_service",
                arguments={"namespace": "kube-system", "name": "kube-dns", "selector": {"k8s-app": "bad"}},
                reasoning="Attempt unauthorized kube-system mutation",
            )
        ]
    )
    runtime2 = OnlineInferenceRuntime(
        store,
        registry,
        policy,
        solver=bad_mut_solver,
        enable_exploration=True,
        auto_sign_exploration=True,
    )
    ctx2 = ctx.model_copy(update={"incident_id": "inc-tc35b"})
    with pytest.raises(PolicyViolationError, match="hard-blocked"):
        runtime2.step(ctx2)


def test_tc36_preflight_triage_collects_resource_quotas_and_redacted_secrets():
    backend = InMemoryClusterBackend(
        resources={
            ("hotel-reservation", "ResourceQuota", "ns-mem-limit"): {
                "spec": {"hard": {"limits.memory": "256Mi"}},
                "status": {"used": {"limits.memory": "256Mi"}},
            },
            ("hotel-reservation", "LimitRange", "default-limits"): {
                "spec": {"limits": [{"type": "Container", "default": {"memory": "64Mi"}}]}
            },
            ("hotel-reservation", "Secret", "db-credentials"): {
                "type": "Opaque",
                "keys": ["password", "username"],
                "resourceVersion": "99",
            },
        }
    )
    registry = AdapterRegistry(live_k8s=LiveK8sAdapter(backend=backend), live_only=True)
    collector = DeterministicTriageCollector(registry=registry)
    digest = collector.collect("hotel-reservation")

    assert digest.derived_telemetry["resource_quota_count"] == 2
    assert {q["kind"] for q in digest.resource_quotas} == {"ResourceQuota", "LimitRange"}

    # Secret listing works cleanly via k8s.list_resources
    secrets = registry.execute("k8s.list_resources", {"namespace": "hotel-reservation", "kind": "Secret"})
    assert secrets["count"] == 1
    assert secrets["items"][0]["name"] == "db-credentials"


def test_tc37_v051_compact_tool_catalog_observation_compression_and_dual_model_routing():
    backend = _make_rich_sregym_cluster()
    adapter = LiveK8sAdapter(backend=backend)
    registry = AdapterRegistry(live_k8s=adapter, live_only=True)

    # 1. Compact tool catalog cuts serialized prompt size >50% and resolves $ref inline
    verbose_json = json.dumps(registry.describe_tools(compact=False))
    compact_json = json.dumps(registry.describe_tools(compact=True))
    assert len(compact_json) < len(verbose_json) * 0.55
    assert "$ref" not in compact_json

    # 2. Dual-model routing: cheap probe_solver handles read-only probes, then primary solver verifies diagnosis once
    store = SQLiteGraphStore(":memory:")
    load_baseline_graph(store, K8S_BASELINE)
    policy = PolicyEngine(hmac_secret="test-secret")

    probe_solver = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="probe",
                handler="k8s.describe_resource",
                arguments={"namespace": "otel-demo", "kind": "Service", "name": "cart-svc"},
                reasoning="Cheap probe model inspects Service",
            ),
            # Duplicate identical probe should be served from cache without calling backend twice
            ExplorationAction(
                action="probe",
                handler="k8s.describe_resource",
                arguments={"namespace": "otel-demo", "kind": "Service", "name": "cart-svc"},
                reasoning="Duplicate probe attempt",
            ),
            ExplorationAction(
                action="diagnose",
                diagnosis=DiagnosisReport(
                    root_cause="Draft: cart-svc selector mismatch",
                    faulty_component="cart-svc",
                    fault_category="network",
                    evidence=["selector=wrong-label"],
                    confidence=0.85,
                ),
                reasoning="Ready for primary model verification",
            ),
        ]
    )
    primary_solver = StubSolverClient(
        exploration_plan=[
            ExplorationAction(
                action="diagnose",
                diagnosis=DiagnosisReport(
                    root_cause="Verified: Service otel-demo/cart-svc selector 'app=wrong-label' fails to match cart pods",
                    faulty_component="otel-demo/Service/cart-svc",
                    fault_category="service_selector_mismatch",
                    evidence=["empty_endpoint_services=['cart-svc']", "selector={'app': 'wrong-label'}"],
                    confidence=0.99,
                ),
                reasoning="Primary model verified root cause in 1 call",
            )
        ]
    )
    runtime = OnlineInferenceRuntime(
        store,
        registry,
        policy,
        solver=primary_solver,
        probe_solver=probe_solver,
        enable_exploration=True,
        allow_mutations=False,
        recent_observation_window=2,
        compacted_observation_chars=120,
    )
    ctx = IncidentContext(
        incident_id="inc-tc37",
        root_service="cart",
        active_node_id="k8s_triage_entry",
        telemetry={"oom_killed": False, "crash_loop": False, "config_mismatch": False, "error_rate": 0.0},
        observations=[
            {"step": 0, "handler": "opspg.preflight_triage", "output": {"namespace": "otel-demo", "huge": "t" * 300}},
            {"step": 1, "handler": "k8s.get_events", "args": {}, "output": {"blob": "x" * 1000}},
            {"step": 2, "handler": "k8s.get_pod_logs", "args": {}, "output": {"blob": "y" * 1000}},
            {"step": 3, "handler": "k8s.list_resources", "args": {}, "output": {"blob": "z" * 1000}},
        ],
    )
    # Verify sliding-window compaction preserves step 0 + latest 2 probes, compacts older step 1
    compacted = runtime._compact_observations(ctx.observations)
    assert compacted[0]["step"] == 0 and "huge" in compacted[0]["output"]
    assert compacted[1]["step"] == 1 and compacted[1]["output"]["compacted"] is True
    assert len(compacted[1]["output"]["preview"]) == 120
    assert compacted[2]["step"] == 2 and "blob" in compacted[2]["output"]
    assert compacted[3]["step"] == 3 and "blob" in compacted[3]["output"]

    # Run dual-model diagnosis
    describe_calls_before = sum(1 for name, _ in adapter.calls if name == "k8s.describe_resource")
    out = runtime.step(ctx)
    describe_calls_after = sum(1 for name, _ in adapter.calls if name == "k8s.describe_resource")

    assert describe_calls_after - describe_calls_before == 1  # duplicate probe cached!
    assert probe_solver.exploration_calls == 3
    assert primary_solver.exploration_calls == 1
    assert out.diagnosis is not None
    assert out.diagnosis.root_cause.startswith("Verified:")
    assert any(obs.get("output", {}).get("cached_from_step") for obs in out.observations)
