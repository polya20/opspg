from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

from opspg.engine.llm_solver import (
    AnthropicSolverClient,
    GeminiSolverClient,
    OpenAICompatibleSolverClient,
)
from opspg.engine.solver import SolverClient, StubSolverClient
from opspg.execution.adapters.k8s_live import (
    K8sClusterBackend,
    KubernetesClientBackend,
    LiveK8sAdapter,
)
from opspg.execution.adapters.observability import ObservabilityAdapter
from opspg.execution.policy import PolicyEngine
from opspg.execution.registry import AdapterRegistry
from opspg.ingestion.bootstrap import load_baseline_graph
from opspg.models.incident import DiagnosisReport, IncidentStatus
from opspg.sregym.runner import SREGymAgent, SREGymIncidentResult, SREGymIncidentSpec
from opspg.store.sqlite_store import SQLiteGraphStore

logger = logging.getLogger("opspg.sregym.driver")


def _resolve_conductor_url() -> str:
    explicit = os.environ.get("SREGYM_API_URL") or os.environ.get("API_URL")
    if explicit:
        return explicit.rstrip("/")
    host = os.environ.get("API_HOSTNAME") or os.environ.get("CONDUCTOR_HOST") or "127.0.0.1"
    port = os.environ.get("API_PORT") or os.environ.get("CONDUCTOR_PORT") or "8000"
    return f"http://{host}:{port}"


def _format_diagnosis_answer(result: SREGymIncidentResult, app_info: Dict[str, Any]) -> str:
    diag: Optional[DiagnosisReport] = result.diagnosis
    if diag is None:
        return (
            f"Root cause analysis for {app_info.get('app_name', 'application')} "
            f"(namespace {app_info.get('namespace', 'default')}): "
            f"{result.escalation_reason or 'No definitive fault isolated within safety budget.'}"
        )
    evidence_str = "; ".join(diag.evidence[:5]) if diag.evidence else "Observed via Kubernetes telemetry/events"
    return (
        f"Root cause: {diag.root_cause}\n"
        f"Faulty component: {diag.faulty_component}\n"
        f"Category: {diag.fault_category}\n"
        f"Evidence: {evidence_str}"
    )


def _submit_stage(
    client: httpx.Client,
    conductor_url: str,
    stage: str,
    solution: str,
) -> Dict[str, Any]:
    resp = client.post(
        f"{conductor_url}/submit",
        json={"solution": solution, "stage": stage},
        timeout=120.0,
    )
    resp.raise_for_status()
    return resp.json()


def _wait_for_stage(
    client: httpx.Client,
    conductor_url: str,
    target_stages: set[str],
    max_wait_seconds: float = 90.0,
    poll_interval: float = 1.0,
) -> str:
    deadline = time.monotonic() + max_wait_seconds
    last_stage = ""
    while time.monotonic() < deadline:
        resp = client.get(f"{conductor_url}/status", timeout=15.0)
        resp.raise_for_status()
        last_stage = str(resp.json().get("stage", ""))
        if last_stage in target_stages or last_stage == "done":
            return last_stage
        time.sleep(poll_interval)
    return last_stage


def _save_trajectory_jsonl(
    store: SQLiteGraphStore,
    problem_id: str,
    result: SREGymIncidentResult,
    output_dir: Optional[str] = None,
) -> Path:
    # Keep OpsPG local trajectories outside SREGym's strict AGENT_LOGS_DIR/trajectory validator
    # unless an explicit output_dir is requested.
    base_dir = output_dir or os.environ.get("OPSPG_TRAJECTORY_DIR") or "/tmp/opspg_trajectories"
    traj_dir = Path(base_dir)
    traj_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%m%d_%H%M%S")
    safe_pid = "".join(c if c.isalnum() or c in "-_" else "_" for c in problem_id)
    out_file = traj_dir / f"{ts}_{safe_pid}_opspg_trajectory.jsonl"

    steps = store.get_trajectories(f"sregym-{problem_id}")
    with out_file.open("w", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {
                    "type": "metadata",
                    "agent": "opspg",
                    "problem_id": problem_id,
                    "tier_used": result.tier_used,
                    "tokens_used": result.tokens_used,
                    "llm_calls": result.llm_calls,
                    "mutations_executed": result.mutations_executed,
                    "status": result.status.value,
                    "total_events": len(steps),
                }
            )
            + "\n"
        )
        for idx, step in enumerate(steps):
            fh.write(json.dumps({"type": "event", "event_index": idx, **step.model_dump(mode="json")}) + "\n")
    return out_file


def run_conductor_session(
    *,
    conductor_url: Optional[str] = None,
    provider: Optional[str] = None,
    model: Optional[str] = None,
    http_client: Optional[httpx.Client] = None,
    cluster_backend: Optional[K8sClusterBackend] = None,
    solver: Optional[SolverClient] = None,
    obs_http_client: Optional[httpx.Client] = None,
    max_exploration_steps: int = 14,
    max_exploration_tokens: int = 250000,
    poll_interval: float = 1.0,
) -> Dict[str, Any]:
    """Full live SREGym Conductor loop: GET /get_app -> OpsPG triage/remediation -> POST /submit."""
    base_url = (conductor_url or _resolve_conductor_url()).rstrip("/")
    client = http_client or httpx.Client(timeout=30.0)

    # 1. Fetch active problem app & stages from Conductor
    app_resp = client.get(f"{base_url}/get_app")
    app_resp.raise_for_status()
    app_info: Dict[str, Any] = app_resp.json()

    status_resp = client.get(f"{base_url}/status")
    status_resp.raise_for_status()
    status_info: Dict[str, Any] = status_resp.json()

    namespace = str(app_info.get("namespace") or "default")
    namespaces: List[str] = list(app_info.get("namespaces") or [namespace])
    app_name = str(app_info.get("app_name") or "sregym-app")
    stages: List[str] = list(app_info.get("stages") or ["diagnosis", "mitigation"])
    problem_id = (
        os.environ.get("PROBLEM_ID")
        or os.environ.get("SREGYM_PROBLEM_ID")
        or f"{app_name}_{int(time.time())}"
    )

    # 2. Boot OpsPG store, live K8s adapter, observability adapter, and LLM solver
    store = SQLiteGraphStore(":memory:")
    baseline = Path(__file__).resolve().parents[3] / "baselines" / "k8s_sre_graph.yaml"
    if baseline.exists():
        load_baseline_graph(store, baseline)

    backend = cluster_backend or KubernetesClientBackend(kubeconfig=os.environ.get("KUBECONFIG"))
    live_k8s = LiveK8sAdapter(backend=backend)

    # Prefer in-cluster Prometheus/Jaeger/Loki via K8s API Service Proxy (no port-forwarding needed)
    obs: Optional[ObservabilityAdapter] = None
    if obs_http_client is not None:
        obs = ObservabilityAdapter(
            prometheus_url=os.environ.get("PROMETHEUS_URL", "http://localhost:9090"),
            jaeger_url=os.environ.get("JAEGER_URL", "http://localhost:16686"),
            loki_url=os.environ.get("LOKI_URL", "http://localhost:3100"),
            http_client=obs_http_client,
        )
    elif hasattr(backend, "proxy_service_get"):
        proxy_fn = getattr(backend, "proxy_service_get")
        try:
            proxy_fn("observe", "prometheus-server", 80, "api/v1/query", {"query": "up"})
            obs = ObservabilityAdapter(k8s_proxy_fn=proxy_fn, observe_namespace="observe")
            logger.info("Connected ObservabilityAdapter via Kubernetes API Service Proxy (namespace=observe)")
        except Exception as exc:
            logger.info("Kubernetes observe proxy check skipped (%s); checking localhost ports", exc)

    if obs is None and obs_http_client is None:
        prom_url = os.environ.get("PROMETHEUS_URL", "http://localhost:9090")
        jaeger_url = os.environ.get("JAEGER_URL", "http://localhost:16686")
        loki_url = os.environ.get("LOKI_URL", "http://localhost:3100")
        any_obs_up = False
        for probe_url in (f"{prom_url}/-/ready", f"{jaeger_url}/api/services", f"{loki_url}/ready"):
            try:
                httpx.get(probe_url, timeout=0.5)
                any_obs_up = True
                break
            except Exception:
                continue
        if any_obs_up:
            obs = ObservabilityAdapter(prometheus_url=prom_url, jaeger_url=jaeger_url, loki_url=loki_url)

    registry = AdapterRegistry(live_k8s=live_k8s, observability=obs, live_only=True)
    policy = PolicyEngine(hmac_secret=os.environ.get("OPSPG_HMAC_SECRET", "sregym-conductor-secret"))

    chosen_provider = (provider or os.environ.get("OPSPG_PROVIDER") or "gemini").lower()
    chosen_model = (
        model
        or os.environ.get("AGENT_MODEL")
        or os.environ.get("SREGYM_AGENT_MODEL")
        or os.environ.get("MODEL")
        or os.environ.get("OPSPG_MODEL")
    )
    probe_solver: Optional[SolverClient] = None
    probe_model_name: Optional[str] = None
    if solver is None:
        if chosen_provider == "gemini":
            primary_model = chosen_model or "gemini-4-carbon"
            solver = GeminiSolverClient(model=primary_model, max_tokens=8192)
            probe_env = os.environ.get("OPSPG_PROBE_MODEL", "").strip()
            if probe_env.lower() not in {"none", "off", "false", "0"}:
                if probe_env:
                    probe_model_name = probe_env
                elif any(tag in primary_model.lower() for tag in ("carbon", "neon", "pro")):
                    probe_model_name = "gemini-4-hydrogen"
                if probe_model_name and probe_model_name != primary_model:
                    probe_solver = GeminiSolverClient(model=probe_model_name, max_tokens=4096)
        elif chosen_provider == "anthropic":
            solver = AnthropicSolverClient(model=chosen_model or "claude-sonnet-4-20250514", max_tokens=1200)
        elif chosen_provider == "stub":
            solver = StubSolverClient()
        else:
            solver = OpenAICompatibleSolverClient(
                model=chosen_model or "gpt-4.1",
                base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
                max_tokens=1200,
            )

    logger.info(
        "OpsPG driver initialized: provider=%s model=%s probe_model=%s namespace=%s",
        chosen_provider,
        chosen_model or "default",
        probe_model_name or "same",
        namespace,
    )

    remaining_s = status_info.get("agent_remaining_seconds")
    deadline_mono: Optional[float] = None
    if isinstance(remaining_s, (int, float)) and remaining_s > 60:
        deadline_mono = time.monotonic() + max(45.0, min(float(remaining_s) - 45.0, 235.0))

    agent = SREGymAgent(
        store=store,
        registry=registry,
        policy=policy,
        solver=solver,
        probe_solver=probe_solver,
        max_mutations=4,
        max_exploration_steps=max_exploration_steps,
        max_exploration_tokens=max_exploration_tokens,
        max_observation_chars=5500,
        auto_sign_mutations=True,
        enable_preflight_triage=True,
        deadline_monotonic=deadline_mono,
    )

    spec = SREGymIncidentSpec(
        problem_id=problem_id,
        namespace=namespace,
        root_service=app_name,
        telemetry={"app_namespaces": namespaces, "current_stage": status_info.get("stage")},
        raw_logs=[f"SREGym app description: {app_info.get('descriptions', '')[:800]}"],
    )

    # 3. Strict two-stage SREGym execution:
    #    Stage 1 (diagnosis): strictly READ-ONLY (allow_mutations=False) -> POST /submit diagnosis
    #    Stage 2 (mitigation): wait for Conductor stage=='mitigation' -> allow_mutations=True -> POST /submit mitigation
    submissions: List[Dict[str, Any]] = []
    current_stage = str(status_info.get("stage") or (stages[0] if stages else "diagnosis"))
    result: SREGymIncidentResult
    prior_ctx = None

    if "diagnosis" in stages or current_stage == "diagnosis":
        result = agent.run_incident(spec, allow_mutations=False)
        prior_ctx = getattr(agent, "last_context", None)
        diag_text = _format_diagnosis_answer(result, app_info)
        diag_resp = _submit_stage(client, base_url, "diagnosis", diag_text)
        submissions.append({"stage": "diagnosis", "response": diag_resp})
    else:
        result = agent.run_incident(spec, allow_mutations=True)

    if "mitigation" in stages:
        next_stage = _wait_for_stage(
            client,
            base_url,
            target_stages={"mitigation", "done"},
            poll_interval=poll_interval,
        )
        if next_stage != "done":
            # Refresh deadline from Conductor for mitigation stage
            try:
                mit_status = client.get(f"{base_url}/status", timeout=10.0).json()
                mit_rem = mit_status.get("agent_remaining_seconds")
                if isinstance(mit_rem, (int, float)) and mit_rem > 40:
                    agent.runtime.deadline_monotonic = time.monotonic() + max(30.0, float(mit_rem) - 35.0)
            except Exception:
                pass
            if prior_ctx is not None:
                result = agent.run_incident(spec, allow_mutations=True, prior_context=prior_ctx)
            mit_summary = (
                f"OpsPG remediated {problem_id} ({result.status.value}) via {result.tier_used} "
                f"in {result.mutations_executed} typed SDK mutation(s)."
            )
            mit_resp = _submit_stage(client, base_url, "mitigation", mit_summary)
            submissions.append({"stage": "mitigation", "response": mit_resp})

    traj_path = _save_trajectory_jsonl(store, problem_id, result)
    summary = {
        "problem_id": problem_id,
        "app_name": app_name,
        "namespace": namespace,
        "result": result.model_dump(mode="json"),
        "submissions": submissions,
        "trajectory_file": str(traj_path),
    }
    logger.info("OpsPG SREGym session complete: %s", json.dumps(summary["result"]))
    return summary


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    summary = run_conductor_session()
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
