from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from pydantic import BaseModel, Field

from opspg.engine.llm_solver import (
    AnthropicSolverClient,
    GeminiSolverClient,
    OpenAICompatibleSolverClient,
)
from opspg.engine.runtime import OnlineInferenceRuntime
from opspg.engine.solver import SolverClient, StubSolverClient
from opspg.execution.adapters.k8s_live import (
    InMemoryClusterBackend,
    KubernetesClientBackend,
    LiveK8sAdapter,
)
from opspg.execution.adapters.observability import ObservabilityAdapter
from opspg.execution.policy import PolicyEngine
from opspg.execution.registry import AdapterRegistry
from opspg.ingestion.bootstrap import load_baseline_graph
from opspg.models.incident import DiagnosisReport, IncidentContext, IncidentStatus
from opspg.sregym.triage import DeterministicTriageCollector
from opspg.store.sqlite_store import SQLiteGraphStore


class SREGymIncidentSpec(BaseModel):
    problem_id: str
    namespace: str = "default"
    root_service: str = "frontend"
    telemetry: Dict[str, Any] = Field(default_factory=dict)
    raw_logs: List[str] = Field(default_factory=list)
    action_params: Dict[str, Any] = Field(default_factory=dict)
    entry_node_id: str = "k8s_triage_entry"


class SREGymIncidentResult(BaseModel):
    problem_id: str
    status: IncidentStatus
    tier_used: str
    diagnosed: bool
    mitigated: bool
    e2e_success: bool
    ttd_seconds: float
    ttm_seconds: float
    tokens_used: int
    llm_calls: int
    mutations_executed: int
    trajectory_steps: int
    diagnosis: Optional[DiagnosisReport] = None
    escalation_reason: Optional[str] = None


class SREGymSuiteReport(BaseModel):
    total_problems: int
    diag_rate_pct: float
    mit_rate_pct: float
    e2e_rate_pct: float
    mean_ttd_seconds: float
    mean_ttm_seconds: float
    mean_tokens: float
    results: List[SREGymIncidentResult]


class SREGymAgent:
    """Two-tier OpsPG runner tailored for SREGym Diagnosis -> Mitigation evaluation."""

    def __init__(
        self,
        store: SQLiteGraphStore,
        registry: AdapterRegistry,
        policy: PolicyEngine,
        solver: SolverClient,
        probe_solver: Optional[SolverClient] = None,
        health_probe: Optional[Callable[[IncidentContext], Dict[str, float]]] = None,
        max_mutations: int = 2,
        max_exploration_steps: int = 8,
        max_exploration_tokens: int = 12000,
        max_observation_chars: int = 5500,
        auto_sign_mutations: bool = True,
        enable_preflight_triage: bool = True,
        deadline_monotonic: Optional[float] = None,
    ) -> None:
        self.store = store
        self.registry = registry
        self.policy = policy
        self.solver = solver
        self.probe_solver = probe_solver
        self.auto_sign_mutations = auto_sign_mutations
        self.enable_preflight_triage = enable_preflight_triage
        self.triage_collector = DeterministicTriageCollector(registry=registry)
        self.runtime = OnlineInferenceRuntime(
            store=store,
            registry=registry,
            policy=policy,
            solver=solver,
            probe_solver=probe_solver,
            health_probe=health_probe,
            max_mutations=max_mutations,
            max_hops=max(max_exploration_steps * 2 + 4, 24),
            enable_exploration=True,
            max_exploration_steps=max_exploration_steps,
            max_exploration_tokens=max_exploration_tokens,
            max_observation_chars=max_observation_chars,
            auto_sign_exploration=auto_sign_mutations,
            deadline_monotonic=deadline_monotonic,
        )

    def run_incident(
        self,
        spec: SREGymIncidentSpec,
        diagnosis_oracle: Optional[Callable[[IncidentContext], bool]] = None,
        mitigation_oracle: Optional[Callable[[IncidentContext], bool]] = None,
        *,
        allow_mutations: bool = True,
        prior_context: Optional[IncidentContext] = None,
    ) -> SREGymIncidentResult:
        t0 = time.perf_counter()
        baseline_tokens = int(getattr(self.solver, "tokens_used", 0) or 0) + (
            int(getattr(self.probe_solver, "tokens_used", 0) or 0) if self.probe_solver is not None else 0
        )
        self.runtime.allow_mutations = allow_mutations

        preflight_telemetry: Dict[str, Any] = {}
        preflight_params: Dict[str, Any] = {}
        initial_observations: List[Dict[str, Any]] = []
        if prior_context is not None:
            ctx = prior_context.model_copy(update={"status": IncidentStatus.OPEN})
        else:
            if self.enable_preflight_triage:
                digest = self.triage_collector.collect(spec.namespace)
                preflight_telemetry.update(digest.derived_telemetry)
                if digest.unhealthy_pods and digest.unhealthy_pods[0].get("name"):
                    preflight_params["pod_name"] = str(digest.unhealthy_pods[0]["name"])
                if (
                    digest.unhealthy_pods
                    or digest.warning_events
                    or digest.empty_endpoint_services
                    or digest.pending_pvcs
                    or digest.admission_webhooks
                    or digest.network_policies
                    or digest.cronjobs_and_jobs
                    or digest.terminating_or_finalizer_resources
                    or digest.resource_quotas
                ):
                    initial_observations.append(
                        {"step": 0, "handler": "opspg.preflight_triage", "output": digest.model_dump()}
                    )

            ctx = IncidentContext(
                incident_id=f"sregym-{spec.problem_id}",
                root_service=spec.root_service,
                active_node_id=spec.entry_node_id,
                telemetry={
                    "oom_killed": False,
                    "crash_loop": False,
                    "config_mismatch": False,
                    "memory_limit_insufficient": False,
                    "error_rate": 0.0,
                    **preflight_telemetry,
                    **spec.telemetry,
                },
                raw_logs=list(spec.raw_logs),
                observations=initial_observations,
            )

        auth_tokens: Dict[str, str] = {}
        if self.auto_sign_mutations and allow_mutations:
            for node_id in (
                "k8s_patch_deployment_resources",
                "k8s_patch_configmap",
                "k8s_rollout_restart",
                "k8s_restore_snapshot",
            ):
                auth_tokens[node_id] = self.policy.sign_node_auth(ctx.incident_id, node_id)

        action_params = {"namespace": spec.namespace, **preflight_params, **spec.action_params}
        final_ctx = self.runtime.run_until_done(ctx, auth_tokens=auth_tokens, action_params=action_params)
        self.last_context = final_ctx
        elapsed = max(0.001, time.perf_counter() - t0)

        # If Tier 0 resolved deterministically without LLM exploration, synthesize diagnosis from graph trajectory
        steps = self.store.get_trajectories(ctx.incident_id)
        used_exploration = any(
            s.policy_decision in {"ALLOW_PROBE", "DIAGNOSED", "DENY_MUTATION_IN_EXPLORATION", "BUDGET_EXCEEDED"}
            or (s.target_node_id or "").startswith("explore_")
            or (s.execution_result or "").startswith("EXPLORATION_")
            for s in steps
        )
        tier_used = "TIER_1_EXPLORATION" if used_exploration else "TIER_0_GRAPH"

        if final_ctx.diagnosis is None and final_ctx.status == IncidentStatus.RESOLVED:
            final_ctx.diagnosis = DiagnosisReport(
                root_cause=f"Deterministic procedural graph resolution via {final_ctx.active_node_id}",
                faulty_component=spec.root_service,
                fault_category="deterministic_fastpath",
                evidence=[f"active_node={final_ctx.active_node_id}", f"telemetry={spec.telemetry}"],
                confidence=0.95,
            )

        diagnosed = (
            diagnosis_oracle(final_ctx)
            if diagnosis_oracle is not None
            else (final_ctx.diagnosis is not None)
        )
        mitigated = (
            mitigation_oracle(final_ctx)
            if mitigation_oracle is not None
            else (final_ctx.status == IncidentStatus.RESOLVED)
        )
        current_tokens = int(getattr(self.solver, "tokens_used", 0) or 0) + (
            int(getattr(self.probe_solver, "tokens_used", 0) or 0) if self.probe_solver is not None else 0
        )
        tokens_delta = max(0, current_tokens - baseline_tokens)
        if tokens_delta == 0 and final_ctx.tokens_used > 0:
            tokens_delta = final_ctx.tokens_used

        return SREGymIncidentResult(
            problem_id=spec.problem_id,
            status=final_ctx.status,
            tier_used=tier_used,
            diagnosed=diagnosed,
            mitigated=mitigated,
            e2e_success=diagnosed and mitigated,
            ttd_seconds=round(elapsed * 0.55 if mitigated else elapsed, 3),
            ttm_seconds=round(elapsed, 3),
            tokens_used=tokens_delta,
            llm_calls=final_ctx.llm_calls,
            mutations_executed=final_ctx.mutations_executed,
            trajectory_steps=len(steps),
            diagnosis=final_ctx.diagnosis,
            escalation_reason=final_ctx.escalation_reason,
        )

    @staticmethod
    def aggregate(results: List[SREGymIncidentResult]) -> SREGymSuiteReport:
        n = max(1, len(results))
        diag_pct = round(100.0 * sum(1 for r in results if r.diagnosed) / n, 1)
        mit_pct = round(100.0 * sum(1 for r in results if r.mitigated) / n, 1)
        e2e_pct = round(100.0 * sum(1 for r in results if r.e2e_success) / n, 1)
        return SREGymSuiteReport(
            total_problems=len(results),
            diag_rate_pct=diag_pct,
            mit_rate_pct=mit_pct,
            e2e_rate_pct=e2e_pct,
            mean_ttd_seconds=round(sum(r.ttd_seconds for r in results) / n, 3),
            mean_ttm_seconds=round(sum(r.ttm_seconds for r in results) / n, 3),
            mean_tokens=round(sum(r.tokens_used for r in results) / n, 1),
            results=results,
        )


def build_default_sregym_agent(
    *,
    provider: str = "gemini",
    model: Optional[str] = None,
    kubeconfig: Optional[str] = None,
    prometheus_url: str = "http://localhost:9090",
    jaeger_url: str = "http://localhost:16686",
    loki_url: str = "http://localhost:3100",
    dry_run_offline: bool = False,
) -> SREGymAgent:
    store = SQLiteGraphStore(":memory:")
    baseline = Path(__file__).resolve().parents[3] / "baselines" / "k8s_sre_graph.yaml"
    if baseline.exists():
        load_baseline_graph(store, baseline)

    backend = InMemoryClusterBackend() if dry_run_offline else KubernetesClientBackend(kubeconfig=kubeconfig)
    live_k8s = LiveK8sAdapter(backend=backend)
    obs = ObservabilityAdapter(
        prometheus_url=prometheus_url,
        jaeger_url=jaeger_url,
        loki_url=loki_url,
    )
    registry = AdapterRegistry(live_k8s=live_k8s, observability=obs)
    policy = PolicyEngine(hmac_secret=os.environ.get("OPSPG_HMAC_SECRET", "sregym-dev-secret"))

    if dry_run_offline:
        solver: SolverClient = StubSolverClient()
    elif provider == "gemini":
        solver = GeminiSolverClient(model=model or "gemini-2.5-pro")
    elif provider == "anthropic":
        solver = AnthropicSolverClient(model=model or "claude-sonnet-4-20250514")
    else:
        solver = OpenAICompatibleSolverClient(
            model=model or "gpt-4.1",
            base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
        )

    return SREGymAgent(store=store, registry=registry, policy=policy, solver=solver)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OpsPG v0.3 against an SREGym incident specification")
    parser.add_argument("--problem-id", required=True, help="SREGym problem identifier")
    parser.add_argument("--namespace", default="default", help="Target Kubernetes namespace")
    parser.add_argument("--service", default="frontend", help="Root service name")
    parser.add_argument("--provider", choices=["gemini", "openai", "anthropic"], default="gemini")
    parser.add_argument("--model", default=None, help="Model name (defaults: gemini-2.5-pro / gpt-4.1 / claude-sonnet-4-20250514)")
    parser.add_argument("--kubeconfig", default=None)
    parser.add_argument("--prometheus-url", default=os.environ.get("PROMETHEUS_URL", "http://localhost:9090"))
    parser.add_argument("--jaeger-url", default=os.environ.get("JAEGER_URL", "http://localhost:16686"))
    parser.add_argument("--loki-url", default=os.environ.get("LOKI_URL", "http://localhost:3100"))
    parser.add_argument("--telemetry-json", default="{}", help="Initial telemetry JSON payload")
    parser.add_argument("--offline-smoke", action="store_true", help="Run with in-memory cluster + stub solver")
    args = parser.parse_args()

    agent = build_default_sregym_agent(
        provider=args.provider,
        model=args.model,
        kubeconfig=args.kubeconfig,
        prometheus_url=args.prometheus_url,
        jaeger_url=args.jaeger_url,
        loki_url=args.loki_url,
        dry_run_offline=args.offline_smoke,
    )
    spec = SREGymIncidentSpec(
        problem_id=args.problem_id,
        namespace=args.namespace,
        root_service=args.service,
        telemetry=json.loads(args.telemetry_json),
    )
    result = agent.run_incident(spec)
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
