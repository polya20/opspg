from __future__ import annotations

import json
from typing import Any, Dict, List
from pydantic import BaseModel, Field

from opspg.engine.subgraph import estimate_tokens
from opspg.execution.registry import AdapterRegistry


class TriageDigest(BaseModel):
    namespace: str
    unhealthy_pods: List[Dict[str, Any]] = Field(default_factory=list)
    pod_error_logs: Dict[str, str] = Field(default_factory=dict)
    warning_events: List[Dict[str, Any]] = Field(default_factory=list)
    empty_endpoint_services: List[str] = Field(default_factory=list)
    pending_pvcs: List[str] = Field(default_factory=list)
    network_policies: List[str] = Field(default_factory=list)
    network_policy_specs: List[Dict[str, Any]] = Field(default_factory=list)
    admission_webhooks: List[Dict[str, Any]] = Field(default_factory=list)
    cronjobs_and_jobs: List[Dict[str, Any]] = Field(default_factory=list)
    terminating_or_finalizer_resources: List[Dict[str, Any]] = Field(default_factory=list)
    recently_mutated_deployments: List[Dict[str, Any]] = Field(default_factory=list)
    derived_telemetry: Dict[str, Any] = Field(default_factory=dict)
    estimated_tokens: int = 0


class DeterministicTriageCollector:
    """Zero-LLM pre-flight cluster triage collector.

    Gathers high-signal Kubernetes anomalies (unhealthy pods + logs, Warning events,
    Services with zero ready endpoints, Pending PVCs, NetworkPolicy specs, Admission
    Webhooks, stuck CronJobs/Jobs, terminating ConfigMaps with finalizers, and
    Deployments with generation > 1) in a single deterministic pass (0 LLM calls).
    """

    def __init__(self, registry: AdapterRegistry, max_digest_tokens: int = 1800) -> None:
        self.registry = registry
        self.max_digest_tokens = max_digest_tokens

    def _safe_call(self, handler: str, params: Dict[str, Any]) -> Dict[str, Any]:
        if not self.registry.is_registered(handler):
            return {}
        try:
            return self.registry.execute(handler, params)
        except Exception:
            return {}

    def collect(self, namespace: str) -> TriageDigest:
        digest = TriageDigest(namespace=namespace)

        # 1. Inspect pods for OOMKilled, CrashLoopBackOff, Pending, Failed, or restarts
        pods_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": "Pod"})
        oom_detected = False
        crash_loop_detected = False
        for pod in pods_resp.get("items", []):
            status = pod.get("status") or {}
            phase = str(pod.get("phase") or status.get("phase", "Running"))
            restarts = int(pod.get("restarts") or status.get("restarts", 0) or 0)
            reason = str(pod.get("reason") or status.get("reason", ""))
            container_statuses = status.get("containerStatuses") or []
            for cs in container_statuses:
                restarts = max(restarts, int(cs.get("restartCount", 0) or 0))
                waiting_reason = str((cs.get("state") or {}).get("waiting", {}).get("reason", ""))
                last_reason = str((cs.get("lastState") or {}).get("terminated", {}).get("reason", ""))
                if "OOMKilled" in (waiting_reason, last_reason, reason):
                    oom_detected = True
                if "CrashLoopBackOff" in (waiting_reason, reason):
                    crash_loop_detected = True

            if "OOMKilled" in reason:
                oom_detected = True
            if "CrashLoopBackOff" in reason:
                crash_loop_detected = True

            if (
                phase != "Running"
                or restarts > 0
                or pod.get("deletionTimestamp")
                or reason in {"OOMKilled", "CrashLoopBackOff", "ImagePullBackOff", "CreateContainerConfigError"}
            ):
                digest.unhealthy_pods.append(
                    {
                        "name": pod.get("name"),
                        "phase": phase,
                        "restarts": restarts,
                        "reason": reason,
                        "labels": pod.get("labels"),
                    }
                )
                if len(digest.pod_error_logs) < 3 and pod.get("name"):
                    log_resp = self._safe_call(
                        "k8s.get_pod_logs",
                        {"namespace": namespace, "pod_name": pod["name"], "tail_lines": 25},
                    )
                    log_text = str(log_resp.get("logs", "")).strip()
                    if log_text:
                        digest.pod_error_logs[pod["name"]] = log_text[-400:]

        # 2. Recent Warning events
        events_resp = self._safe_call("k8s.get_events", {"namespace": namespace, "limit": 20})
        for ev in events_resp.get("events", []):
            if str(ev.get("type", "")).lower() == "warning":
                digest.warning_events.append(
                    {
                        "reason": ev.get("reason"),
                        "object": ev.get("involved_object"),
                        "message": str(ev.get("message", ""))[:180],
                    }
                )
                msg = str(ev.get("message", ""))
                if "OOMKilled" in msg or "OOM" in str(ev.get("reason", "")):
                    oom_detected = True
                if "BackOff" in str(ev.get("reason", "")):
                    crash_loop_detected = True
        digest.warning_events = digest.warning_events[:10]

        # 3. Services with empty Endpoints
        eps_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": "Endpoints"})
        for ep in eps_resp.get("items", []):
            subsets = ep.get("subsets") or []
            has_addr = any(bool(s.get("addresses")) for s in subsets if isinstance(s, dict))
            if not has_addr and ep.get("name"):
                digest.empty_endpoint_services.append(str(ep["name"]))

        # 4. Pending / Unbound PVCs
        pvc_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": "PersistentVolumeClaim"})
        for pvc in pvc_resp.get("items", []):
            phase = str((pvc.get("status") or {}).get("phase", "Bound"))
            if phase != "Bound" and pvc.get("name"):
                digest.pending_pvcs.append(str(pvc["name"]))

        # 5. Active NetworkPolicies with specs
        np_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": "NetworkPolicy"})
        digest.network_policies = [str(n["name"]) for n in np_resp.get("items", []) if n.get("name")][:10]
        digest.network_policy_specs = [
            {"name": n.get("name"), "spec": n.get("spec", {})}
            for n in np_resp.get("items", [])[:6]
            if n.get("name")
        ]

        # 6. Active Mutating/Validating Admission Webhooks (including rules & service target)
        for kind in ("MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"):
            wh_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": kind})
            for item in wh_resp.get("items", []):
                for wh in item.get("webhooks") or []:
                    digest.admission_webhooks.append(
                        {
                            "kind": kind,
                            "config_name": item.get("name"),
                            "webhook_name": wh.get("name"),
                            "failure_policy": wh.get("failurePolicy"),
                            "timeout_seconds": wh.get("timeoutSeconds"),
                            "rules": (wh.get("rules") or [])[:2],
                            "service": wh.get("service"),
                        }
                    )
        digest.admission_webhooks = digest.admission_webhooks[:8]

        # 7. CronJobs and non-succeeded Jobs (catches sidecar-blocked Jobs immediately)
        cj_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": "CronJob"})
        for cj in cj_resp.get("items", [])[:6]:
            digest.cronjobs_and_jobs.append({"kind": "CronJob", **cj})
        job_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": "Job"})
        for jb in job_resp.get("items", [])[:8]:
            if jb.get("active") or jb.get("failed"):
                digest.cronjobs_and_jobs.append({"kind": "Job", **jb})

        # 8. ConfigMaps stuck terminating or carrying finalizers (catches finalizer deadlocks)
        cm_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": "ConfigMap"})
        for cm in cm_resp.get("items", []):
            if cm.get("deletionTimestamp") or cm.get("finalizers"):
                digest.terminating_or_finalizer_resources.append(
                    {
                        "kind": "ConfigMap",
                        "name": cm.get("name"),
                        "finalizers": cm.get("finalizers"),
                        "deletionTimestamp": cm.get("deletionTimestamp"),
                    }
                )

        # 9. Recently mutated Deployments (generation > 1)
        dep_resp = self._safe_call("k8s.list_resources", {"namespace": namespace, "kind": "Deployment"})
        for dep in dep_resp.get("items", []):
            gen = int(dep.get("generation") or 1)
            if gen > 1:
                digest.recently_mutated_deployments.append(
                    {
                        "name": dep.get("name"),
                        "generation": gen,
                        "replicas": dep.get("replicas"),
                        "readyReplicas": dep.get("readyReplicas"),
                    }
                )

        digest.derived_telemetry = {
            "oom_killed": oom_detected,
            "crash_loop": crash_loop_detected,
            "unhealthy_pod_count": len(digest.unhealthy_pods),
            "empty_endpoint_count": len(digest.empty_endpoint_services),
            "pending_pvc_count": len(digest.pending_pvcs),
            "network_policy_count": len(digest.network_policies),
            "admission_webhook_count": len(digest.admission_webhooks),
            "cronjob_job_anomaly_count": len(digest.cronjobs_and_jobs),
            "finalizer_stuck_count": len(digest.terminating_or_finalizer_resources),
            "mutated_deployment_count": len(digest.recently_mutated_deployments),
        }

        serialized = json.dumps(digest.model_dump(exclude={"estimated_tokens"}), separators=(",", ":"))
        digest.estimated_tokens = estimate_tokens(serialized)
        if digest.estimated_tokens > self.max_digest_tokens:
            digest.warning_events = digest.warning_events[:4]
            digest.pod_error_logs = {k: v[-200:] for k, v in list(digest.pod_error_logs.items())[:2]}
            serialized = json.dumps(digest.model_dump(exclude={"estimated_tokens"}), separators=(",", ":"))
            digest.estimated_tokens = estimate_tokens(serialized)

        return digest
