from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Type
from pydantic import BaseModel
from opspg.execution.adapters.aws import AwsAdapter, CheckRdsCpuInput, Ec2RebootInput
from opspg.execution.adapters.k8s import (
    GetPodsInput,
    K8sAdapter,
    PatchRateLimitInput,
    RollbackRateLimitInput,
)
from opspg.execution.adapters.k8s_live import (
    ClearFinalizersInput,
    DeletePodInput,
    DescribeResourceInput,
    GetEventsInput,
    GetPodLogsInput,
    ListResourcesInput,
    LiveK8sAdapter,
    PatchClusterRoleInput,
    PatchConfigMapInput,
    PatchCronJobInput,
    PatchDeploymentInput,
    PatchIngressInput,
    PatchNetworkPolicyInput,
    PatchPvcInput,
    PatchRbacRoleInput,
    PatchResourceQuotaInput,
    PatchServiceInput,
    PatchStatefulSetInput,
    PatchWebhookInput,
    RestoreSnapshotInput,
    RolloutRestartInput,
)
from opspg.execution.adapters.observability import (
    JaegerServicesInput,
    JaegerTracesInput,
    LokiQueryInput,
    ObservabilityAdapter,
    PromQueryInput,
    PromQueryRangeInput,
)
from opspg.execution.adapters.topology_advisory import (
    BlastRadiusInput,
    PastIncidentsInput,
    RecentChangesInput,
    TemporalTopologyAdvisoryAdapter,
)


@dataclass(frozen=True)
class RegisteredHandler:
    schema_cls: Type[BaseModel]
    fn: Callable[[Any], Dict[str, Any]]
    read_only: bool
    description: str


class AdapterRegistry:
    """Zero-shell typed SDK handler registry with Pydantic argument validation."""

    def __init__(
        self,
        k8s: K8sAdapter | None = None,
        aws: AwsAdapter | None = None,
        live_k8s: LiveK8sAdapter | None = None,
        observability: ObservabilityAdapter | None = None,
        topology_advisory: TemporalTopologyAdvisoryAdapter | None = None,
        live_only: bool = False,
    ):
        self.k8s = k8s or K8sAdapter()
        self.aws = aws or AwsAdapter()
        self.live_k8s = live_k8s
        self.observability = observability
        self.topology_advisory = topology_advisory
        self._handlers: Dict[str, RegisteredHandler] = {}

        if not live_only:
            # Default v0.1 baseline handlers
            self.register("k8s.get_pods", GetPodsInput, self.k8s.get_pods, read_only=True, description="List pods in a Kubernetes namespace")
            self.register("k8s.patch_rate_limit", PatchRateLimitInput, self.k8s.patch_rate_limit, read_only=False, description="Apply ingress rate-limit patch to deployment")
            self.register("k8s.rollback_rate_limit", RollbackRateLimitInput, self.k8s.rollback_rate_limit, read_only=False, description="Rollback ingress rate-limit patch")
            self.register("aws.check_rds_cpu", CheckRdsCpuInput, self.aws.check_rds_cpu, read_only=True, description="Inspect AWS RDS CPU telemetry")
            self.register("aws.ec2_reboot", Ec2RebootInput, self.aws.ec2_reboot, read_only=False, description="Reboot EC2 instance")

        if self.live_k8s is not None:
            self.register_live_k8s(self.live_k8s)
        if self.observability is not None:
            self.register_observability(self.observability)
        if self.topology_advisory is not None:
            self.register_topology_advisory(self.topology_advisory)

    def register(
        self,
        handler_key: str,
        schema_cls: Type[BaseModel],
        fn: Callable[[Any], Dict[str, Any]],
        *,
        read_only: bool = True,
        description: str = "",
    ) -> None:
        self._handlers[handler_key] = RegisteredHandler(
            schema_cls=schema_cls,
            fn=fn,
            read_only=read_only,
            description=description,
        )

    def register_live_k8s(self, adapter: LiveK8sAdapter) -> None:
        self.live_k8s = adapter
        self.register("k8s.list_resources", ListResourcesInput, adapter.list_resources, read_only=True, description="List Kubernetes resources in a namespace")
        self.register("k8s.describe_resource", DescribeResourceInput, adapter.describe_resource, read_only=True, description="Read full manifest/status for a Kubernetes resource")
        self.register("k8s.get_events", GetEventsInput, adapter.get_events, read_only=True, description="List recent Kubernetes events in a namespace")
        self.register("k8s.get_pod_logs", GetPodLogsInput, adapter.get_pod_logs, read_only=True, description="Fetch recent container logs for a pod")
        self.register("k8s.patch_deployment", PatchDeploymentInput, adapter.patch_deployment, read_only=False, description="Dry-run validated typed patch for a Deployment (replicas, image, env, limits, security_context)")
        self.register("k8s.patch_statefulset", PatchStatefulSetInput, adapter.patch_statefulset, read_only=False, description="Dry-run validated typed patch for a StatefulSet (replicas, image, env, limits, security_context)")
        self.register("k8s.patch_configmap", PatchConfigMapInput, adapter.patch_configmap, read_only=False, description="Dry-run validated typed patch for a ConfigMap")
        self.register("k8s.patch_service", PatchServiceInput, adapter.patch_service, read_only=False, description="Dry-run validated typed patch for a Service (selector, ports, internal_traffic_policy)")
        self.register("k8s.patch_network_policy", PatchNetworkPolicyInput, adapter.patch_network_policy, read_only=False, description="Dry-run validated typed patch or safe deletion for a NetworkPolicy")
        self.register("k8s.patch_ingress", PatchIngressInput, adapter.patch_ingress, read_only=False, description="Dry-run validated typed patch for an Ingress backend or annotations")
        self.register("k8s.patch_pvc", PatchPvcInput, adapter.patch_pvc, read_only=False, description="Dry-run validated typed patch for a PersistentVolumeClaim storage request or class")
        self.register("k8s.patch_resource_quota", PatchResourceQuotaInput, adapter.patch_resource_quota, read_only=False, description="Dry-run validated typed update or removal of a namespace ResourceQuota")
        self.register("k8s.patch_rbac_role", PatchRbacRoleInput, adapter.patch_rbac_role, read_only=False, description="Least-privilege typed patch for a namespaced RBAC Role (wildcards blocked)")
        self.register("k8s.patch_cluster_role", PatchClusterRoleInput, adapter.patch_cluster_role, read_only=False, description="Least-privilege typed patch for a ClusterRole (wildcards blocked)")
        self.register("k8s.patch_cronjob", PatchCronJobInput, adapter.patch_cronjob, read_only=False, description="Typed patch for a CronJob (convert blocking sidecar to native initContainer, remove container, suspend, or set activeDeadlineSeconds)")
        self.register("k8s.clear_finalizers", ClearFinalizersInput, adapter.clear_finalizers, read_only=False, description="Safely clear stuck metadata.finalizers on a terminating ConfigMap, PVC, Pod, Service, or Job")
        self.register("k8s.patch_webhook", PatchWebhookInput, adapter.patch_webhook, read_only=False, description="Dry-run validated typed patch or removal of a failing Admission Webhook")
        self.register("k8s.rollout_restart", RolloutRestartInput, adapter.rollout_restart, read_only=False, description="Trigger a Deployment rollout restart")
        self.register("k8s.delete_pod", DeletePodInput, adapter.delete_pod, read_only=False, description="Delete a wedged or CrashLoop pod")
        self.register("k8s.restore_snapshot", RestoreSnapshotInput, adapter.restore_snapshot, read_only=False, description="Restore pre-mutation snapshot for rollback")

    def register_observability(self, adapter: ObservabilityAdapter) -> None:
        self.observability = adapter
        self.register("obs.prom_query", PromQueryInput, adapter.prom_query, read_only=True, description="Run an instant PromQL query against Prometheus")
        self.register("obs.prom_query_range", PromQueryRangeInput, adapter.prom_query_range, read_only=True, description="Run a range PromQL query against Prometheus")
        self.register("obs.jaeger_services", JaegerServicesInput, adapter.jaeger_services, read_only=True, description="List traced services in Jaeger")
        self.register("obs.jaeger_traces", JaegerTracesInput, adapter.jaeger_traces, read_only=True, description="Search distributed traces and error spans in Jaeger")
        self.register("obs.loki_query", LokiQueryInput, adapter.loki_query, read_only=True, description="Search structured container logs via Loki LogQL")

    def register_topology_advisory(self, adapter: TemporalTopologyAdvisoryAdapter) -> None:
        self.topology_advisory = adapter
        self.register("topo.service_blast_radius", BlastRadiusInput, adapter.service_blast_radius, read_only=True, description="Read-only bi-temporal upstream/downstream service blast radius")
        self.register("topo.recent_changes", RecentChangesInput, adapter.recent_changes, read_only=True, description="Read-only recent CI/CD deploy and config changes on a service and its dependencies")
        self.register("topo.past_incidents", PastIncidentsInput, adapter.past_incidents, read_only=True, description="Read-only historical incident root causes and resolutions for a service")

    def is_registered(self, handler_key: str) -> bool:
        return handler_key in self._handlers

    def is_read_only(self, handler_key: str) -> bool:
        if handler_key not in self._handlers:
            raise KeyError(f"Unregistered SDK handler: '{handler_key}'")
        return self._handlers[handler_key].read_only

    def list_handlers(self, *, read_only_only: bool = False) -> List[str]:
        return [
            k
            for k, entry in self._handlers.items()
            if (not read_only_only or entry.read_only)
        ]

    @staticmethod
    def _compact_type(prop: Dict[str, Any], defs: Dict[str, Any]) -> str:
        if "$ref" in prop:
            ref_name = str(prop["$ref"]).rsplit("/", 1)[-1]
            target = defs.get(ref_name, {})
            if "properties" in target:
                sub = ", ".join(
                    f"{k}:{AdapterRegistry._compact_type(v, defs)}"
                    for k, v in target["properties"].items()
                )
                return "{" + sub + "}"
            return ref_name
        if "anyOf" in prop:
            non_null = [t for t in prop["anyOf"] if t.get("type") != "null"]
            if len(non_null) == 1:
                return AdapterRegistry._compact_type(non_null[0], defs)
            return "|".join(AdapterRegistry._compact_type(t, defs) for t in non_null)
        if "enum" in prop:
            vals = prop["enum"]
            if len(vals) <= 6:
                return "enum[" + "|".join(str(v) for v in vals) + "]"
            return f"enum[{len(vals)} values]"
        ptype = prop.get("type", "any")
        if ptype == "array":
            item_t = AdapterRegistry._compact_type(prop.get("items", {}), defs)
            return f"list[{item_t}]"
        if ptype == "object":
            ap = prop.get("additionalProperties")
            if isinstance(ap, dict):
                return f"dict[str,{AdapterRegistry._compact_type(ap, defs)}]"
            return "dict"
        return str(ptype)

    def describe_tools(self, *, read_only_only: bool = False, compact: bool = True) -> List[Dict[str, Any]]:
        tools: List[Dict[str, Any]] = []
        for key, entry in self._handlers.items():
            if read_only_only and not entry.read_only:
                continue
            schema = entry.schema_cls.model_json_schema()
            if not compact:
                tools.append(
                    {
                        "handler": key,
                        "read_only": entry.read_only,
                        "description": entry.description,
                        "parameters": {
                            "properties": schema.get("properties", {}),
                            "required": schema.get("required", []),
                        },
                    }
                )
                continue
            defs = schema.get("$defs") or {}
            req = set(schema.get("required") or [])
            params: Dict[str, str] = {}
            for pname, pspec in (schema.get("properties") or {}).items():
                tstr = self._compact_type(pspec, defs)
                suffix = " (required)" if pname in req else "?"
                default_val = pspec.get("default")
                if default_val not in (None, {}, []) and pname not in req:
                    suffix = f" (default={default_val!r})"
                desc = str(pspec.get("description") or "").strip()
                if desc:
                    params[pname] = f"{tstr}{suffix}: {desc[:90]}"
                else:
                    params[pname] = f"{tstr}{suffix}"
            tools.append(
                {
                    "handler": key,
                    "read_only": entry.read_only,
                    "description": entry.description,
                    "params": params,
                }
            )
        return tools

    def execute(self, handler_key: str, raw_params: Dict[str, Any]) -> Dict[str, Any]:
        if handler_key not in self._handlers:
            raise KeyError(f"Unregistered SDK handler: '{handler_key}'")
        entry = self._handlers[handler_key]
        validated = entry.schema_cls.model_validate(raw_params)
        return entry.fn(validated)
