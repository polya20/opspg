from __future__ import annotations

import copy
import json
import re
import uuid
from typing import Any, Dict, List, Literal, Optional, Protocol
from pydantic import BaseModel, Field, field_validator

SAFE_K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
SAFE_LABEL_SELECTOR = re.compile(r"^[a-zA-Z0-9._/=,!-]*$")
SAFE_CONTAINER_IMAGE = re.compile(r"^[a-zA-Z0-9._:/@-]+$")

ALLOWED_RESOURCE_KINDS = Literal[
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Service",
    "ConfigMap",
    "Ingress",
    "NetworkPolicy",
    "PersistentVolumeClaim",
    "Endpoints",
    "ResourceQuota",
    "LimitRange",
    "Secret",
    "Role",
    "RoleBinding",
    "ClusterRole",
    "ClusterRoleBinding",
    "ServiceAccount",
    "ValidatingWebhookConfiguration",
    "MutatingWebhookConfiguration",
    "Job",
    "CronJob",
    "Node",
]


def _validate_k8s_name(value: str) -> str:
    if not SAFE_K8S_NAME.match(value):
        raise ValueError(f"Invalid Kubernetes identifier (possible injection): '{value}'")
    return value


def _validate_selector(value: str) -> str:
    if not SAFE_LABEL_SELECTOR.match(value):
        raise ValueError(f"Invalid Kubernetes selector: '{value}'")
    return value


def _clean_manifest(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Strip noisy server-side-apply managedFields and last-applied-configuration bloat."""
    cleaned = copy.deepcopy(obj)
    meta = cleaned.get("metadata")
    if isinstance(meta, dict):
        meta.pop("managedFields", None)
        meta.pop("managed_fields", None)
        annotations = meta.get("annotations")
        if isinstance(annotations, dict):
            annotations.pop("kubectl.kubernetes.io/last-applied-configuration", None)
    return cleaned


class ListResourcesInput(BaseModel):
    namespace: str = Field(default="default")
    kind: ALLOWED_RESOURCE_KINDS = Field(default="Pod")
    label_selector: str = Field(default="")

    @field_validator("namespace")
    @classmethod
    def check_ns(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("label_selector")
    @classmethod
    def check_sel(cls, v: str) -> str:
        return _validate_selector(v)


class DescribeResourceInput(BaseModel):
    namespace: str = Field(default="default")
    kind: ALLOWED_RESOURCE_KINDS
    name: str

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class GetEventsInput(BaseModel):
    namespace: str = Field(default="default")
    involved_object: Optional[str] = Field(default=None)
    limit: int = Field(default=25, ge=1, le=100)

    @field_validator("namespace")
    @classmethod
    def check_ns(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("involved_object")
    @classmethod
    def check_obj(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_k8s_name(v)
        return v


class GetPodLogsInput(BaseModel):
    namespace: str = Field(default="default")
    pod_name: str
    container: Optional[str] = Field(default=None)
    tail_lines: int = Field(default=80, ge=1, le=500)
    previous: bool = Field(default=False)

    @field_validator("namespace", "pod_name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("container")
    @classmethod
    def check_container(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_k8s_name(v)
        return v


class ResourceLimitsSpec(BaseModel):
    cpu: Optional[str] = Field(default=None, pattern=r"^[0-9]+(m)?$")
    memory: Optional[str] = Field(default=None, pattern=r"^[0-9]+(Ki|Mi|Gi)$")


class SecurityContextSpec(BaseModel):
    run_as_user: Optional[int] = Field(default=None, ge=0, le=65535)
    run_as_non_root: Optional[bool] = Field(default=None)
    read_only_root_filesystem: Optional[bool] = Field(default=None)
    privileged: Optional[bool] = Field(default=None)


class PatchDeploymentInput(BaseModel):
    namespace: str = Field(default="default")
    deployment: str
    replicas: Optional[int] = Field(default=None, ge=0, le=100)
    container: Optional[str] = Field(default=None)
    image: Optional[str] = Field(default=None)
    env_updates: Dict[str, str] = Field(default_factory=dict)
    env_remove: List[str] = Field(default_factory=list)
    command: Optional[List[str]] = Field(default=None)
    args: Optional[List[str]] = Field(default=None)
    container_ports: Optional[List[int]] = Field(default=None)
    node_selector: Optional[Dict[str, str]] = Field(
        default=None,
        description="Set pod nodeSelector; pass empty dict {} to clear an unschedulable nodeSelector",
    )
    remove_init_container: Optional[str] = Field(
        default=None,
        description="Name of a blocking initContainer to remove from spec.template.spec.initContainers",
    )
    limits: Optional[ResourceLimitsSpec] = Field(default=None)
    requests: Optional[ResourceLimitsSpec] = Field(default=None)
    security_context: Optional[SecurityContextSpec] = Field(default=None)

    @field_validator("namespace", "deployment")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("container", "remove_init_container")
    @classmethod
    def check_container(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_k8s_name(v)
        return v

    @field_validator("image")
    @classmethod
    def check_image(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not SAFE_CONTAINER_IMAGE.match(v):
            raise ValueError(f"Invalid container image reference: '{v}'")
        return v


class PatchStatefulSetInput(BaseModel):
    namespace: str = Field(default="default")
    statefulset: str
    replicas: Optional[int] = Field(default=None, ge=0, le=50)
    container: Optional[str] = Field(default=None)
    image: Optional[str] = Field(default=None)
    env_updates: Dict[str, str] = Field(default_factory=dict)
    limits: Optional[ResourceLimitsSpec] = Field(default=None)
    requests: Optional[ResourceLimitsSpec] = Field(default=None)
    security_context: Optional[SecurityContextSpec] = Field(default=None)

    @field_validator("namespace", "statefulset")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("container")
    @classmethod
    def check_container(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_k8s_name(v)
        return v

    @field_validator("image")
    @classmethod
    def check_image(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not SAFE_CONTAINER_IMAGE.match(v):
            raise ValueError(f"Invalid container image reference: '{v}'")
        return v


class PatchConfigMapInput(BaseModel):
    namespace: str = Field(default="default")
    name: str
    data_updates: Dict[str, str] = Field(..., min_length=1)

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class ServicePortSpec(BaseModel):
    name: Optional[str] = Field(default=None)
    port: int = Field(..., ge=1, le=65535)
    target_port: int = Field(..., ge=1, le=65535)
    protocol: Literal["TCP", "UDP"] = "TCP"


class PatchServiceInput(BaseModel):
    namespace: str = Field(default="default")
    name: str
    selector: Optional[Dict[str, str]] = Field(default=None)
    ports: Optional[List[ServicePortSpec]] = Field(default=None)
    internal_traffic_policy: Optional[Literal["Cluster", "Local"]] = Field(default=None)

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class PatchNetworkPolicyInput(BaseModel):
    namespace: str = Field(default="default")
    name: str
    pod_selector_match_labels: Optional[Dict[str, str]] = Field(default=None)
    allow_ingress_from_labels: Optional[Dict[str, str]] = Field(default=None)
    allow_ingress_ports: Optional[List[int]] = Field(default=None)
    allow_egress_ports: Optional[List[int]] = Field(default=None)
    delete_policy: bool = Field(default=False)

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class PatchIngressInput(BaseModel):
    namespace: str = Field(default="default")
    name: str
    backend_service: Optional[str] = Field(default=None)
    backend_port: Optional[int] = Field(default=None, ge=1, le=65535)
    annotations: Dict[str, str] = Field(default_factory=dict)

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("backend_service")
    @classmethod
    def check_svc(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_k8s_name(v)
        return v


class PatchPvcInput(BaseModel):
    namespace: str = Field(default="default")
    name: str
    storage_request: Optional[str] = Field(default=None, pattern=r"^[0-9]+(Mi|Gi|Ti)$")
    storage_class_name: Optional[str] = Field(default=None)

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("storage_class_name")
    @classmethod
    def check_sc(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_k8s_name(v)
        return v


class RbacRuleSpec(BaseModel):
    api_groups: List[str] = Field(default_factory=lambda: [""])
    resources: List[str] = Field(..., min_length=1)
    verbs: List[str] = Field(..., min_length=1)


class PatchRbacRoleInput(BaseModel):
    namespace: str = Field(default="default")
    name: str
    rules: List[RbacRuleSpec] = Field(..., min_length=1)

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class PatchClusterRoleInput(BaseModel):
    name: str
    rules: List[RbacRuleSpec] = Field(..., min_length=1)

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _validate_k8s_name(v)


class PatchCronJobInput(BaseModel):
    namespace: str = Field(default="default")
    name: str
    suspend: Optional[bool] = Field(default=None)
    convert_sidecar_to_native_init: Optional[str] = Field(
        default=None,
        description="Name of a sidecar container in spec.jobTemplate.spec.template.spec.containers to convert into a native initContainer with restartPolicy=Always",
    )
    remove_container: Optional[str] = Field(
        default=None,
        description="Name of a blocking sidecar container to remove from CronJob pod template",
    )
    active_deadline_seconds: Optional[int] = Field(default=None, ge=10, le=3600)

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("convert_sidecar_to_native_init", "remove_container")
    @classmethod
    def check_opt_container(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_k8s_name(v)
        return v


class ClearFinalizersInput(BaseModel):
    namespace: str = Field(default="default")
    kind: Literal["ConfigMap", "PersistentVolumeClaim", "Pod", "Service", "Job"]
    name: str

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class PatchResourceQuotaInput(BaseModel):
    namespace: str = Field(default="default")
    name: str
    hard_limits: Optional[Dict[str, str]] = Field(default=None)
    delete_quota: bool = Field(default=False)

    @field_validator("namespace", "name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class PatchWebhookInput(BaseModel):
    kind: Literal["ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"]
    name: str
    webhook_name: str
    timeout_seconds: Optional[int] = Field(default=None, ge=1, le=30)
    failure_policy: Optional[Literal["Ignore", "Fail"]] = Field(default=None)
    delete_webhook: bool = Field(default=False)

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _validate_k8s_name(v)


class RolloutRestartInput(BaseModel):
    namespace: str = Field(default="default")
    deployment: str

    @field_validator("namespace", "deployment")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class DeletePodInput(BaseModel):
    namespace: str = Field(default="default")
    pod_name: str

    @field_validator("namespace", "pod_name")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_name(v)


class RestoreSnapshotInput(BaseModel):
    namespace: str = Field(default="default")
    snapshot_id: Optional[str] = Field(default=None)
    deployment: Optional[str] = Field(default=None)
    name: Optional[str] = Field(default=None)

    @field_validator("namespace")
    @classmethod
    def check_ns(cls, v: str) -> str:
        return _validate_k8s_name(v)

    @field_validator("deployment", "name")
    @classmethod
    def check_opt_names(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_k8s_name(v)
        return v


_CLUSTER_SCOPED_KINDS = {
    "ValidatingWebhookConfiguration",
    "MutatingWebhookConfiguration",
    "ClusterRole",
    "ClusterRoleBinding",
    "Node",
}


class K8sClusterBackend(Protocol):
    """Pluggable Kubernetes API backend (live python-kubernetes client or deterministic simulator)."""

    def list_resources(self, namespace: str, kind: str, label_selector: str) -> List[Dict[str, Any]]: ...

    def get_resource(self, namespace: str, kind: str, name: str) -> Dict[str, Any]: ...

    def get_events(self, namespace: str, involved_object: Optional[str], limit: int) -> List[Dict[str, Any]]: ...

    def get_pod_logs(
        self, namespace: str, pod_name: str, container: Optional[str], tail_lines: int, previous: bool
    ) -> str: ...

    def patch_resource(
        self, namespace: str, kind: str, name: str, patch_body: Dict[str, Any], dry_run: bool = False
    ) -> Dict[str, Any]: ...

    def replace_resource(
        self, namespace: str, kind: str, name: str, full_body: Dict[str, Any], dry_run: bool = False
    ) -> Dict[str, Any]: ...

    def delete_resource(self, namespace: str, kind: str, name: str) -> Dict[str, Any]: ...

    def delete_pod(self, namespace: str, pod_name: str) -> Dict[str, Any]: ...


class InMemoryClusterBackend:
    """Deterministic cluster backend for offline simulation and SREGym replay testing."""

    def __init__(
        self,
        resources: Optional[Dict[tuple[str, str, str], Dict[str, Any]]] = None,
        events: Optional[List[Dict[str, Any]]] = None,
        pod_logs: Optional[Dict[tuple[str, str], str]] = None,
        fail_dry_run_for: Optional[set[str]] = None,
    ) -> None:
        self.resources: Dict[tuple[str, str, str], Dict[str, Any]] = resources or {}
        self.events: List[Dict[str, Any]] = events or []
        self.pod_logs: Dict[tuple[str, str], str] = pod_logs or {}
        self.fail_dry_run_for: set[str] = fail_dry_run_for or set()
        self.patch_history: List[Dict[str, Any]] = []

    def list_resources(self, namespace: str, kind: str, label_selector: str) -> List[Dict[str, Any]]:
        results = []
        for (ns, k, name), obj in self.resources.items():
            if k == kind and (ns == namespace or k in _CLUSTER_SCOPED_KINDS):
                results.append({"name": name, "namespace": ns, "kind": k, **_clean_manifest(obj)})
        return results

    def get_resource(self, namespace: str, kind: str, name: str) -> Dict[str, Any]:
        key = (namespace, kind, name)
        if key not in self.resources and kind in _CLUSTER_SCOPED_KINDS:
            key = ("_cluster", kind, name)
        if key not in self.resources:
            raise KeyError(f"{kind} '{namespace}/{name}' not found")
        return _clean_manifest(self.resources[key])

    def get_events(self, namespace: str, involved_object: Optional[str], limit: int) -> List[Dict[str, Any]]:
        filtered = [
            e
            for e in self.events
            if e.get("namespace", namespace) == namespace
            and (involved_object is None or e.get("involved_object") == involved_object)
        ]
        return filtered[:limit]

    def get_pod_logs(
        self, namespace: str, pod_name: str, container: Optional[str], tail_lines: int, previous: bool
    ) -> str:
        raw = self.pod_logs.get((namespace, pod_name), "")
        lines = raw.splitlines()
        return "\n".join(lines[-tail_lines:])

    def patch_resource(
        self, namespace: str, kind: str, name: str, patch_body: Dict[str, Any], dry_run: bool = False
    ) -> Dict[str, Any]:
        if dry_run and name in self.fail_dry_run_for:
            raise ValueError(f"Server-side dry-run rejected patch for {kind} '{namespace}/{name}'")
        key = (namespace, kind, name)
        if key not in self.resources and kind in _CLUSTER_SCOPED_KINDS:
            key = ("_cluster", kind, name)
        if key not in self.resources:
            if not dry_run:
                self.resources[key] = copy.deepcopy(patch_body)
                return copy.deepcopy(self.resources[key])
            raise KeyError(f"{kind} '{namespace}/{name}' not found")
        if dry_run:
            return {"dry_run": "ok", "kind": kind, "name": name}
        self._deep_merge(self.resources[key], patch_body)
        self.patch_history.append(
            {"namespace": namespace, "kind": kind, "name": name, "patch": copy.deepcopy(patch_body)}
        )
        return copy.deepcopy(self.resources[key])

    def replace_resource(
        self, namespace: str, kind: str, name: str, full_body: Dict[str, Any], dry_run: bool = False
    ) -> Dict[str, Any]:
        if dry_run and name in self.fail_dry_run_for:
            raise ValueError(f"Server-side dry-run rejected replace for {kind} '{namespace}/{name}'")
        key = (namespace, kind, name)
        if key not in self.resources and kind in _CLUSTER_SCOPED_KINDS:
            key = ("_cluster", kind, name)
        if key not in self.resources:
            raise KeyError(f"{kind} '{namespace}/{name}' not found")
        if dry_run:
            return {"dry_run": "ok", "kind": kind, "name": name}
        self.resources[key] = copy.deepcopy(full_body)
        self.patch_history.append(
            {"namespace": namespace, "kind": kind, "name": name, "replace": copy.deepcopy(full_body)}
        )
        return copy.deepcopy(self.resources[key])

    def delete_resource(self, namespace: str, kind: str, name: str) -> Dict[str, Any]:
        key = (namespace, kind, name)
        if key not in self.resources and kind in _CLUSTER_SCOPED_KINDS:
            key = ("_cluster", kind, name)
        if key in self.resources:
            del self.resources[key]
        return {"deleted": name, "kind": kind, "namespace": namespace}

    def delete_pod(self, namespace: str, pod_name: str) -> Dict[str, Any]:
        return self.delete_resource(namespace, "Pod", pod_name)

    @staticmethod
    def _deep_merge(target: Dict[str, Any], patch: Dict[str, Any]) -> None:
        for k, v in patch.items():
            if isinstance(v, dict) and isinstance(target.get(k), dict):
                InMemoryClusterBackend._deep_merge(target[k], v)
            else:
                target[k] = copy.deepcopy(v)


class KubernetesClientBackend:
    """Real Kubernetes API backend using the official `kubernetes` Python SDK (zero shell)."""

    def __init__(self, kubeconfig: Optional[str] = None, context: Optional[str] = None) -> None:
        try:
            from kubernetes import client, config  # type: ignore[import-untyped]
        except ImportError as exc:
            raise RuntimeError(
                "Live Kubernetes backend requires `pip install 'opspg[k8s]'` (kubernetes package)."
            ) from exc

        if kubeconfig:
            config.load_kube_config(config_file=kubeconfig, context=context)
        else:
            try:
                config.load_incluster_config()
            except Exception:
                config.load_kube_config(context=context)

        self.core_v1 = client.CoreV1Api()
        self.apps_v1 = client.AppsV1Api()
        self.net_v1 = client.NetworkingV1Api()
        self.rbac_v1 = client.RbacAuthorizationV1Api()
        self.admission_v1 = client.AdmissionregistrationV1Api()
        self.batch_v1 = client.BatchV1Api()
        self._api_client = client.ApiClient()

    def _to_dict(self, obj: Any) -> Dict[str, Any]:
        return self._api_client.sanitize_for_serialization(obj)

    def proxy_service_get(
        self,
        namespace: str,
        service: str,
        port: int,
        path: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Query an in-cluster HTTP service (Prometheus/Jaeger/Loki) via K8s API Service Proxy."""
        clean_path = path.lstrip("/")
        resource_path = f"/api/v1/namespaces/{namespace}/services/http:{service}:{port}/proxy/{clean_path}"
        query_params = [(k, str(v)) for k, v in (params or {}).items() if v is not None]
        raw_resp = self._api_client.call_api(
            resource_path,
            "GET",
            query_params=query_params,
            auth_settings=["BearerToken"],
            response_type="str",
            _preload_content=True,
            _request_timeout=10,
        )
        body = raw_resp[0] if isinstance(raw_resp, tuple) else raw_resp
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        return json.loads(body)

    def _summarize_item(self, kind: str, item: Any) -> Dict[str, Any]:
        meta = getattr(item, "metadata", None)
        name = getattr(meta, "name", "")
        ns = getattr(meta, "namespace", None) or "_cluster"
        labels = self._to_dict(getattr(meta, "labels", None) or {})
        base: Dict[str, Any] = {"name": name, "namespace": ns, "kind": kind}

        if kind == "Pod":
            st = getattr(item, "status", None)
            cstatuses = getattr(st, "container_statuses", None) or []
            restarts = sum(int(getattr(c, "restart_count", 0) or 0) for c in cstatuses)
            ready_cnt = sum(1 for c in cstatuses if getattr(c, "ready", False))
            reasons = []
            for c in cstatuses:
                w = getattr(getattr(c, "state", None), "waiting", None)
                t = getattr(getattr(c, "last_state", None), "terminated", None)
                if w and getattr(w, "reason", None):
                    reasons.append(w.reason)
                elif t and getattr(t, "reason", None):
                    reasons.append(t.reason)
            base.update(
                {
                    "phase": getattr(st, "phase", ""),
                    "ready": f"{ready_cnt}/{len(cstatuses)}",
                    "restarts": restarts,
                    "reason": ",".join(reasons) or getattr(st, "reason", "") or "",
                    "podIP": getattr(st, "pod_ip", None),
                    "labels": labels,
                    "deletionTimestamp": str(getattr(meta, "deletion_timestamp", "") or "") or None,
                    "status": {
                        "phase": getattr(st, "phase", ""),
                        "restarts": restarts,
                        "reason": ",".join(reasons) or getattr(st, "reason", "") or "",
                    },
                }
            )
            return base

        if kind in {"Deployment", "StatefulSet", "DaemonSet"}:
            st = self._to_dict(getattr(item, "status", {}) or {})
            sp = getattr(item, "spec", None)
            tmpl = getattr(getattr(sp, "template", None), "spec", None)
            containers = [
                {"name": c.name, "image": c.image}
                for c in (getattr(tmpl, "containers", None) or [])
            ]
            base.update(
                {
                    "generation": getattr(meta, "generation", 1),
                    "replicas": getattr(sp, "replicas", None),
                    "readyReplicas": st.get("readyReplicas", 0),
                    "containers": containers,
                    "labels": labels,
                }
            )
            return base

        if kind == "Service":
            sp = self._to_dict(getattr(item, "spec", {}) or {})
            base.update(
                {
                    "clusterIP": sp.get("clusterIP"),
                    "type": sp.get("type"),
                    "selector": sp.get("selector"),
                    "ports": sp.get("ports"),
                    "internalTrafficPolicy": sp.get("internalTrafficPolicy"),
                }
            )
            return base

        if kind == "Endpoints":
            base["subsets"] = self._to_dict(getattr(item, "subsets", None) or [])
            return base

        if kind == "ConfigMap":
            data = getattr(item, "data", None) or {}
            base.update(
                {
                    "keys": sorted(list(data.keys()))[:25],
                    "finalizers": list(getattr(meta, "finalizers", None) or []),
                    "deletionTimestamp": str(getattr(meta, "deletion_timestamp", "") or "") or None,
                }
            )
            return base

        if kind == "Secret":
            data = getattr(item, "data", None) or {}
            base.update(
                {
                    "type": getattr(item, "type", None),
                    "keys": sorted(list(data.keys()))[:25],
                    "creationTimestamp": str(getattr(meta, "creation_timestamp", "") or ""),
                    "resourceVersion": getattr(meta, "resource_version", None),
                }
            )
            return base

        if kind in {"ResourceQuota", "LimitRange"}:
            base["spec"] = self._to_dict(getattr(item, "spec", {}) or {})
            base["status"] = self._to_dict(getattr(item, "status", {}) or {})
            return base

        if kind == "NetworkPolicy":
            base["spec"] = self._to_dict(getattr(item, "spec", {}) or {})
            return base

        if kind == "PersistentVolumeClaim":
            base["status"] = self._to_dict(getattr(item, "status", {}) or {})
            base["spec"] = self._to_dict(getattr(item, "spec", {}) or {})
            base["finalizers"] = list(getattr(meta, "finalizers", None) or [])
            return base

        if kind == "CronJob":
            sp = getattr(item, "spec", None)
            st = self._to_dict(getattr(item, "status", {}) or {})
            pod_spec = getattr(getattr(getattr(sp, "job_template", None), "spec", None), "template", None)
            ps = getattr(pod_spec, "spec", None)
            base.update(
                {
                    "schedule": getattr(sp, "schedule", None),
                    "suspend": getattr(sp, "suspend", False),
                    "active_jobs": len(st.get("active") or []),
                    "containers": [c.name for c in (getattr(ps, "containers", None) or [])],
                    "init_containers": [c.name for c in (getattr(ps, "init_containers", None) or [])],
                }
            )
            return base

        if kind == "Job":
            st = self._to_dict(getattr(item, "status", {}) or {})
            ps = getattr(getattr(getattr(item, "spec", None), "template", None), "spec", None)
            base.update(
                {
                    "active": st.get("active", 0),
                    "succeeded": st.get("succeeded", 0),
                    "failed": st.get("failed", 0),
                    "containers": [c.name for c in (getattr(ps, "containers", None) or [])],
                }
            )
            return base

        if kind in {"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"}:
            base["webhooks"] = [
                {
                    "name": wh.name,
                    "failurePolicy": getattr(wh, "failure_policy", None),
                    "timeoutSeconds": getattr(wh, "timeout_seconds", None),
                    "rules": self._to_dict(getattr(wh, "rules", None) or [])[:4],
                    "service": self._to_dict(getattr(getattr(wh, "client_config", None), "service", None)),
                }
                for wh in (getattr(item, "webhooks", None) or [])
            ]
            return base

        if kind in {"Role", "ClusterRole"}:
            base["rules"] = self._to_dict(getattr(item, "rules", None) or [])[:8]
            return base

        if kind in {"RoleBinding", "ClusterRoleBinding"}:
            base["roleRef"] = self._to_dict(getattr(item, "role_ref", None) or {})
            base["subjects"] = self._to_dict(getattr(item, "subjects", None) or [])[:6]
            return base

        base["status"] = self._to_dict(getattr(item, "status", {}) or {})
        return base

    def list_resources(self, namespace: str, kind: str, label_selector: str) -> List[Dict[str, Any]]:
        kw = {"label_selector": label_selector} if label_selector else {}
        if kind == "Pod":
            items = self.core_v1.list_namespaced_pod(namespace, **kw).items
        elif kind == "Deployment":
            items = self.apps_v1.list_namespaced_deployment(namespace, **kw).items
        elif kind == "StatefulSet":
            items = self.apps_v1.list_namespaced_stateful_set(namespace, **kw).items
        elif kind == "DaemonSet":
            items = self.apps_v1.list_namespaced_daemon_set(namespace, **kw).items
        elif kind == "Service":
            items = self.core_v1.list_namespaced_service(namespace, **kw).items
        elif kind == "ConfigMap":
            items = self.core_v1.list_namespaced_config_map(namespace, **kw).items
        elif kind == "Ingress":
            items = self.net_v1.list_namespaced_ingress(namespace, **kw).items
        elif kind == "NetworkPolicy":
            items = self.net_v1.list_namespaced_network_policy(namespace, **kw).items
        elif kind == "PersistentVolumeClaim":
            items = self.core_v1.list_namespaced_persistent_volume_claim(namespace, **kw).items
        elif kind == "Endpoints":
            items = self.core_v1.list_namespaced_endpoints(namespace, **kw).items
        elif kind == "ResourceQuota":
            items = self.core_v1.list_namespaced_resource_quota(namespace, **kw).items
        elif kind == "LimitRange":
            items = self.core_v1.list_namespaced_limit_range(namespace, **kw).items
        elif kind == "Secret":
            items = self.core_v1.list_namespaced_secret(namespace, **kw).items
        elif kind == "Role":
            items = self.rbac_v1.list_namespaced_role(namespace, **kw).items
        elif kind == "RoleBinding":
            items = self.rbac_v1.list_namespaced_role_binding(namespace, **kw).items
        elif kind == "ClusterRole":
            items = [
                r for r in self.rbac_v1.list_cluster_role(**kw).items
                if not str(r.metadata.name).startswith("system:")
            ]
        elif kind == "ClusterRoleBinding":
            items = [
                r for r in self.rbac_v1.list_cluster_role_binding(**kw).items
                if not str(r.metadata.name).startswith("system:")
            ]
        elif kind == "ServiceAccount":
            items = self.core_v1.list_namespaced_service_account(namespace, **kw).items
        elif kind == "Job":
            items = self.batch_v1.list_namespaced_job(namespace, **kw).items
        elif kind == "CronJob":
            items = self.batch_v1.list_namespaced_cron_job(namespace, **kw).items
        elif kind == "ValidatingWebhookConfiguration":
            items = self.admission_v1.list_validating_webhook_configuration(**kw).items
        elif kind == "MutatingWebhookConfiguration":
            items = self.admission_v1.list_mutating_webhook_configuration(**kw).items
        elif kind == "Node":
            items = self.core_v1.list_node(**kw).items
        else:
            raise ValueError(f"Unsupported resource kind: {kind}")
        return [self._summarize_item(kind, item) for item in items]

    def get_resource(self, namespace: str, kind: str, name: str) -> Dict[str, Any]:
        if kind == "Pod":
            obj = self.core_v1.read_namespaced_pod(name, namespace)
        elif kind == "Deployment":
            obj = self.apps_v1.read_namespaced_deployment(name, namespace)
        elif kind == "StatefulSet":
            obj = self.apps_v1.read_namespaced_stateful_set(name, namespace)
        elif kind == "DaemonSet":
            obj = self.apps_v1.read_namespaced_daemon_set(name, namespace)
        elif kind == "Service":
            obj = self.core_v1.read_namespaced_service(name, namespace)
        elif kind == "ConfigMap":
            obj = self.core_v1.read_namespaced_config_map(name, namespace)
        elif kind == "NetworkPolicy":
            obj = self.net_v1.read_namespaced_network_policy(name, namespace)
        elif kind == "Ingress":
            obj = self.net_v1.read_namespaced_ingress(name, namespace)
        elif kind == "PersistentVolumeClaim":
            obj = self.core_v1.read_namespaced_persistent_volume_claim(name, namespace)
        elif kind == "Endpoints":
            obj = self.core_v1.read_namespaced_endpoints(name, namespace)
        elif kind == "ResourceQuota":
            obj = self.core_v1.read_namespaced_resource_quota(name, namespace)
        elif kind == "LimitRange":
            obj = self.core_v1.read_namespaced_limit_range(name, namespace)
        elif kind == "Secret":
            obj = self.core_v1.read_namespaced_secret(name, namespace)
            d = _clean_manifest(self._to_dict(obj))
            if isinstance(d.get("data"), dict):
                d["data"] = {k: "<REDACTED>" for k in d["data"].keys()}
            return d
        elif kind == "Role":
            obj = self.rbac_v1.read_namespaced_role(name, namespace)
        elif kind == "RoleBinding":
            obj = self.rbac_v1.read_namespaced_role_binding(name, namespace)
        elif kind == "ClusterRole":
            obj = self.rbac_v1.read_cluster_role(name)
        elif kind == "ClusterRoleBinding":
            obj = self.rbac_v1.read_cluster_role_binding(name)
        elif kind == "ServiceAccount":
            obj = self.core_v1.read_namespaced_service_account(name, namespace)
        elif kind == "Job":
            obj = self.batch_v1.read_namespaced_job(name, namespace)
        elif kind == "CronJob":
            obj = self.batch_v1.read_namespaced_cron_job(name, namespace)
        elif kind == "ValidatingWebhookConfiguration":
            obj = self.admission_v1.read_validating_webhook_configuration(name)
        elif kind == "MutatingWebhookConfiguration":
            obj = self.admission_v1.read_mutating_webhook_configuration(name)
        elif kind == "Node":
            obj = self.core_v1.read_node(name)
        else:
            raise ValueError(f"Unsupported resource kind: {kind}")
        return _clean_manifest(self._to_dict(obj))

    def get_events(self, namespace: str, involved_object: Optional[str], limit: int) -> List[Dict[str, Any]]:
        kw: Dict[str, Any] = {"limit": limit}
        if involved_object:
            kw["field_selector"] = f"involvedObject.name={involved_object}"
        events = self.core_v1.list_namespaced_event(namespace, **kw).items
        return [
            {
                "type": ev.type,
                "reason": ev.reason,
                "message": ev.message,
                "involved_object": ev.involved_object.name if ev.involved_object else None,
                "count": ev.count,
            }
            for ev in events[:limit]
        ]

    def get_pod_logs(
        self, namespace: str, pod_name: str, container: Optional[str], tail_lines: int, previous: bool
    ) -> str:
        kw: Dict[str, Any] = {"tail_lines": tail_lines, "previous": previous}
        if container:
            kw["container"] = container
        return str(self.core_v1.read_namespaced_pod_log(pod_name, namespace, **kw))

    def patch_resource(
        self, namespace: str, kind: str, name: str, patch_body: Dict[str, Any], dry_run: bool = False
    ) -> Dict[str, Any]:
        kw = {"dry_run": "All"} if dry_run else {}
        if kind == "Deployment":
            obj = self.apps_v1.patch_namespaced_deployment(name, namespace, patch_body, **kw)
        elif kind == "StatefulSet":
            obj = self.apps_v1.patch_namespaced_stateful_set(name, namespace, patch_body, **kw)
        elif kind == "ConfigMap":
            obj = self.core_v1.patch_namespaced_config_map(name, namespace, patch_body, **kw)
        elif kind == "Service":
            obj = self.core_v1.patch_namespaced_service(name, namespace, patch_body, **kw)
        elif kind == "NetworkPolicy":
            obj = self.net_v1.patch_namespaced_network_policy(name, namespace, patch_body, **kw)
        elif kind == "Ingress":
            obj = self.net_v1.patch_namespaced_ingress(name, namespace, patch_body, **kw)
        elif kind == "PersistentVolumeClaim":
            obj = self.core_v1.patch_namespaced_persistent_volume_claim(name, namespace, patch_body, **kw)
        elif kind == "ResourceQuota":
            obj = self.core_v1.patch_namespaced_resource_quota(name, namespace, patch_body, **kw)
        elif kind == "Pod":
            obj = self.core_v1.patch_namespaced_pod(name, namespace, patch_body, **kw)
        elif kind == "Job":
            obj = self.batch_v1.patch_namespaced_job(name, namespace, patch_body, **kw)
        elif kind == "CronJob":
            obj = self.batch_v1.patch_namespaced_cron_job(name, namespace, patch_body, **kw)
        elif kind == "Role":
            obj = self.rbac_v1.patch_namespaced_role(name, namespace, patch_body, **kw)
        elif kind == "ClusterRole":
            obj = self.rbac_v1.patch_cluster_role(name, patch_body, **kw)
        elif kind == "ValidatingWebhookConfiguration":
            obj = self.admission_v1.patch_validating_webhook_configuration(name, patch_body, **kw)
        elif kind == "MutatingWebhookConfiguration":
            obj = self.admission_v1.patch_mutating_webhook_configuration(name, patch_body, **kw)
        else:
            raise ValueError(f"Unsupported patch kind: {kind}")
        return _clean_manifest(self._to_dict(obj))

    def replace_resource(
        self, namespace: str, kind: str, name: str, full_body: Dict[str, Any], dry_run: bool = False
    ) -> Dict[str, Any]:
        kw = {"dry_run": "All"} if dry_run else {}
        if kind == "Deployment":
            obj = self.apps_v1.replace_namespaced_deployment(name, namespace, full_body, **kw)
        elif kind == "CronJob":
            obj = self.batch_v1.replace_namespaced_cron_job(name, namespace, full_body, **kw)
        elif kind == "ResourceQuota":
            obj = self.core_v1.replace_namespaced_resource_quota(name, namespace, full_body, **kw)
        else:
            return self.patch_resource(namespace, kind, name, full_body, dry_run=dry_run)
        return _clean_manifest(self._to_dict(obj))

    def delete_resource(self, namespace: str, kind: str, name: str) -> Dict[str, Any]:
        if kind == "Pod":
            self.core_v1.delete_namespaced_pod(name, namespace)
        elif kind == "NetworkPolicy":
            self.net_v1.delete_namespaced_network_policy(name, namespace)
        elif kind == "ResourceQuota":
            self.core_v1.delete_namespaced_resource_quota(name, namespace)
        elif kind == "ValidatingWebhookConfiguration":
            self.admission_v1.delete_validating_webhook_configuration(name)
        elif kind == "MutatingWebhookConfiguration":
            self.admission_v1.delete_mutating_webhook_configuration(name)
        else:
            raise ValueError(f"Unsupported delete kind: {kind}")
        return {"deleted": name, "kind": kind, "namespace": namespace}

    def delete_pod(self, namespace: str, pod_name: str) -> Dict[str, Any]:
        return self.delete_resource(namespace, "Pod", pod_name)


class LiveK8sAdapter:
    """Zero-shell typed Kubernetes adapter with server-side dry-run and automatic rollback snapshots."""

    def __init__(self, backend: K8sClusterBackend, max_log_chars: int = 3600) -> None:
        self.backend = backend
        self.max_log_chars = max_log_chars
        self.snapshots: Dict[str, Dict[str, Any]] = {}
        self.latest_snapshot_by_resource: Dict[tuple[str, str], str] = {}
        self.calls: List[tuple[str, Dict[str, Any]]] = []

    def list_resources(self, args: ListResourcesInput) -> Dict[str, Any]:
        self.calls.append(("k8s.list_resources", args.model_dump()))
        items = self.backend.list_resources(args.namespace, args.kind, args.label_selector)
        return {"namespace": args.namespace, "kind": args.kind, "count": len(items), "items": items[:40]}

    def describe_resource(self, args: DescribeResourceInput) -> Dict[str, Any]:
        self.calls.append(("k8s.describe_resource", args.model_dump()))
        obj = self.backend.get_resource(args.namespace, args.kind, args.name)
        return {"namespace": args.namespace, "kind": args.kind, "name": args.name, "manifest": obj}

    def get_events(self, args: GetEventsInput) -> Dict[str, Any]:
        self.calls.append(("k8s.get_events", args.model_dump()))
        events = self.backend.get_events(args.namespace, args.involved_object, args.limit)
        return {"namespace": args.namespace, "count": len(events), "events": events}

    def get_pod_logs(self, args: GetPodLogsInput) -> Dict[str, Any]:
        self.calls.append(("k8s.get_pod_logs", args.model_dump()))
        logs = self.backend.get_pod_logs(
            args.namespace, args.pod_name, args.container, args.tail_lines, args.previous
        )
        truncated = len(logs) > self.max_log_chars
        if truncated:
            logs = logs[-self.max_log_chars :]
        return {
            "namespace": args.namespace,
            "pod_name": args.pod_name,
            "truncated": truncated,
            "logs": logs,
        }

    def _capture_snapshot(self, namespace: str, kind: str, name: str) -> str:
        before = self.backend.get_resource(namespace, kind, name)
        snap_id = f"snap-{uuid.uuid4().hex[:10]}"
        self.snapshots[snap_id] = {
            "snapshot_id": snap_id,
            "namespace": namespace,
            "kind": kind,
            "name": name,
            "manifest": before,
        }
        self.latest_snapshot_by_resource[(namespace, name)] = snap_id
        return snap_id

    def _build_workload_patch(
        self,
        default_container: str,
        replicas: Optional[int],
        container: Optional[str],
        image: Optional[str],
        env_updates: Dict[str, str],
        limits: Optional[ResourceLimitsSpec],
        requests: Optional[ResourceLimitsSpec],
        security_context: Optional[SecurityContextSpec],
        env_remove: Optional[List[str]] = None,
        command: Optional[List[str]] = None,
        args_list: Optional[List[str]] = None,
        current_manifest: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        patch_body: Dict[str, Any] = {"spec": {}}
        if replicas is not None:
            patch_body["spec"]["replicas"] = replicas

        container_patch: Dict[str, Any] = {}
        target_container = container or default_container
        if image is not None:
            container_patch["image"] = image
        if command is not None:
            container_patch["command"] = list(command)
        if args_list is not None:
            container_patch["args"] = list(args_list)

        if env_remove and current_manifest is not None:
            containers = (
                (current_manifest.get("spec") or {})
                .get("template", {})
                .get("spec", {})
                .get("containers", [])
            )
            existing_env: List[Dict[str, Any]] = []
            for c in containers:
                if c.get("name") == target_container or len(containers) == 1:
                    target_container = c.get("name", target_container)
                    existing_env = [e for e in (c.get("env") or []) if e.get("name") not in set(env_remove)]
                    break
            for k, v in env_updates.items():
                existing_env = [e for e in existing_env if e.get("name") != k]
                existing_env.append({"name": k, "value": v})
            container_patch["env"] = existing_env
        elif env_updates:
            container_patch["env"] = [{"name": k, "value": v} for k, v in env_updates.items()]

        if limits or requests:
            resources: Dict[str, Any] = {}
            if limits:
                resources["limits"] = limits.model_dump(exclude_none=True)
            if requests:
                resources["requests"] = requests.model_dump(exclude_none=True)
            container_patch["resources"] = resources
        if security_context is not None:
            sc: Dict[str, Any] = {}
            if security_context.run_as_user is not None:
                sc["runAsUser"] = security_context.run_as_user
            if security_context.run_as_non_root is not None:
                sc["runAsNonRoot"] = security_context.run_as_non_root
            if security_context.read_only_root_filesystem is not None:
                sc["readOnlyRootFilesystem"] = security_context.read_only_root_filesystem
            if security_context.privileged is not None:
                sc["privileged"] = security_context.privileged
            if sc:
                container_patch["securityContext"] = sc

        if container_patch:
            container_patch["name"] = target_container
            patch_body["spec"]["template"] = {"spec": {"containers": [container_patch]}}
        return patch_body

    def _apply_deployment_manifest_edits(
        self,
        current: Dict[str, Any],
        args: PatchDeploymentInput,
    ) -> Dict[str, Any]:
        updated = copy.deepcopy(current)
        spec = updated.setdefault("spec", {})
        if args.replicas is not None:
            spec["replicas"] = args.replicas

        pod_spec = spec.setdefault("template", {}).setdefault("spec", {})
        if args.node_selector is not None:
            if len(args.node_selector) == 0:
                pod_spec.pop("nodeSelector", None)
            else:
                pod_spec["nodeSelector"] = dict(args.node_selector)

        if args.remove_init_container:
            inits = [
                c
                for c in (pod_spec.get("initContainers") or [])
                if c.get("name") != args.remove_init_container
            ]
            if inits:
                pod_spec["initContainers"] = inits
            else:
                pod_spec.pop("initContainers", None)

        needs_container_edit = any(
            [
                args.image is not None,
                bool(args.env_updates),
                bool(args.env_remove),
                args.command is not None,
                args.args is not None,
                args.container_ports is not None,
                args.limits is not None,
                args.requests is not None,
                args.security_context is not None,
            ]
        )
        if needs_container_edit:
            containers = list(pod_spec.get("containers") or [])
            target_name = args.container or args.deployment
            target_c: Optional[Dict[str, Any]] = None
            for c in containers:
                if c.get("name") == target_name:
                    target_c = c
                    break
            if target_c is None and len(containers) == 1:
                target_c = containers[0]
            if target_c is None and args.container is None and containers:
                target_c = containers[0]
            if target_c is None:
                target_c = {"name": target_name}
                containers.append(target_c)
            pod_spec["containers"] = containers

            if args.image is not None:
                target_c["image"] = args.image
            if args.command is not None:
                target_c["command"] = list(args.command)
            if args.args is not None:
                target_c["args"] = list(args.args)

            if args.env_remove or args.env_updates:
                remove_set = set(args.env_remove) | set(args.env_updates.keys())
                # Deduplicate existing env entries by name (eliminating env shadowing)
                deduped: List[Dict[str, Any]] = []
                seen_names: Dict[str, int] = {}
                for item in (target_c.get("env") or []):
                    ename = item.get("name")
                    if ename in remove_set:
                        continue
                    if ename is not None and ename in seen_names:
                        deduped[seen_names[ename]] = item
                    else:
                        if ename is not None:
                            seen_names[ename] = len(deduped)
                        deduped.append(item)
                for k, v in args.env_updates.items():
                    deduped.append({"name": k, "value": v})
                target_c["env"] = deduped

            if args.container_ports is not None:
                existing_ports = list(target_c.get("ports") or [])
                if len(existing_ports) == len(args.container_ports) and existing_ports:
                    new_ports = []
                    for old_p, new_num in zip(existing_ports, args.container_ports):
                        p_copy = copy.deepcopy(old_p)
                        p_copy["containerPort"] = new_num
                        new_ports.append(p_copy)
                    target_c["ports"] = new_ports
                else:
                    target_c["ports"] = [
                        {"containerPort": p, "protocol": "TCP"} for p in args.container_ports
                    ]

            if args.limits or args.requests:
                resources = target_c.setdefault("resources", {})
                if args.limits:
                    resources.setdefault("limits", {}).update(args.limits.model_dump(exclude_none=True))
                if args.requests:
                    resources.setdefault("requests", {}).update(args.requests.model_dump(exclude_none=True))

            if args.security_context is not None:
                sc = target_c.setdefault("securityContext", {})
                if args.security_context.run_as_user is not None:
                    sc["runAsUser"] = args.security_context.run_as_user
                if args.security_context.run_as_non_root is not None:
                    sc["runAsNonRoot"] = args.security_context.run_as_non_root
                if args.security_context.read_only_root_filesystem is not None:
                    sc["readOnlyRootFilesystem"] = args.security_context.read_only_root_filesystem
                if args.security_context.privileged is not None:
                    sc["privileged"] = args.security_context.privileged

        return updated

    def patch_deployment(self, args: PatchDeploymentInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_deployment", args.model_dump()))
        current = self.backend.get_resource(args.namespace, "Deployment", args.deployment)
        needs_replace = any(
            [
                bool(args.env_remove),
                bool(args.env_updates),
                bool(args.remove_init_container),
                args.container_ports is not None,
                args.node_selector is not None,
                args.command is not None,
                args.args is not None,
            ]
        )
        if needs_replace:
            updated = self._apply_deployment_manifest_edits(current, args)
            self.backend.replace_resource(args.namespace, "Deployment", args.deployment, updated, dry_run=True)
            snap_id = self._capture_snapshot(args.namespace, "Deployment", args.deployment)
            self.backend.replace_resource(args.namespace, "Deployment", args.deployment, updated, dry_run=False)
        else:
            patch_body = self._build_workload_patch(
                args.deployment,
                args.replicas,
                args.container,
                args.image,
                args.env_updates,
                args.limits,
                args.requests,
                args.security_context,
                env_remove=args.env_remove,
                command=args.command,
                args_list=args.args,
                current_manifest=current,
            )
            self.backend.patch_resource(args.namespace, "Deployment", args.deployment, patch_body, dry_run=True)
            snap_id = self._capture_snapshot(args.namespace, "Deployment", args.deployment)
            self.backend.patch_resource(args.namespace, "Deployment", args.deployment, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "Deployment",
            "namespace": args.namespace,
            "deployment": args.deployment,
            "snapshot_id": snap_id,
        }

    def patch_statefulset(self, args: PatchStatefulSetInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_statefulset", args.model_dump()))
        patch_body = self._build_workload_patch(
            args.statefulset,
            args.replicas,
            args.container,
            args.image,
            args.env_updates,
            args.limits,
            args.requests,
            args.security_context,
        )
        self.backend.patch_resource(args.namespace, "StatefulSet", args.statefulset, patch_body, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, "StatefulSet", args.statefulset)
        self.backend.patch_resource(args.namespace, "StatefulSet", args.statefulset, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "StatefulSet",
            "namespace": args.namespace,
            "statefulset": args.statefulset,
            "snapshot_id": snap_id,
        }

    def patch_configmap(self, args: PatchConfigMapInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_configmap", args.model_dump()))
        patch_body = {"data": dict(args.data_updates)}
        self.backend.patch_resource(args.namespace, "ConfigMap", args.name, patch_body, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, "ConfigMap", args.name)
        self.backend.patch_resource(args.namespace, "ConfigMap", args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "ConfigMap",
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_service(self, args: PatchServiceInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_service", args.model_dump()))
        spec: Dict[str, Any] = {}
        if args.selector is not None:
            spec["selector"] = dict(args.selector)
        if args.ports is not None:
            spec["ports"] = [
                {
                    **({"name": p.name} if p.name else {}),
                    "port": p.port,
                    "targetPort": p.target_port,
                    "protocol": p.protocol,
                }
                for p in args.ports
            ]
        if args.internal_traffic_policy is not None:
            spec["internalTrafficPolicy"] = args.internal_traffic_policy
        patch_body = {"spec": spec}
        self.backend.patch_resource(args.namespace, "Service", args.name, patch_body, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, "Service", args.name)
        self.backend.patch_resource(args.namespace, "Service", args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "Service",
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_network_policy(self, args: PatchNetworkPolicyInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_network_policy", args.model_dump()))
        snap_id = self._capture_snapshot(args.namespace, "NetworkPolicy", args.name)
        if args.delete_policy:
            self.backend.delete_resource(args.namespace, "NetworkPolicy", args.name)
            return {
                "status": "deleted",
                "kind": "NetworkPolicy",
                "namespace": args.namespace,
                "name": args.name,
                "snapshot_id": snap_id,
            }
        spec: Dict[str, Any] = {}
        if args.pod_selector_match_labels is not None:
            spec["podSelector"] = {"matchLabels": dict(args.pod_selector_match_labels)}
        if args.allow_ingress_from_labels is not None or args.allow_ingress_ports is not None:
            rule: Dict[str, Any] = {}
            if args.allow_ingress_from_labels is not None:
                rule["from"] = [{"podSelector": {"matchLabels": dict(args.allow_ingress_from_labels)}}]
            if args.allow_ingress_ports is not None:
                rule["ports"] = [{"protocol": "TCP", "port": p} for p in args.allow_ingress_ports]
            spec["ingress"] = [rule]
        if args.allow_egress_ports is not None:
            spec["egress"] = [{"ports": [{"protocol": "TCP", "port": p} for p in args.allow_egress_ports]}]
        patch_body = {"spec": spec}
        self.backend.patch_resource(args.namespace, "NetworkPolicy", args.name, patch_body, dry_run=True)
        self.backend.patch_resource(args.namespace, "NetworkPolicy", args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "NetworkPolicy",
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_ingress(self, args: PatchIngressInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_ingress", args.model_dump()))
        patch_body: Dict[str, Any] = {}
        if args.annotations:
            patch_body["metadata"] = {"annotations": dict(args.annotations)}
        if args.backend_service and args.backend_port:
            patch_body["spec"] = {
                "defaultBackend": {
                    "service": {"name": args.backend_service, "port": {"number": args.backend_port}}
                }
            }
        self.backend.patch_resource(args.namespace, "Ingress", args.name, patch_body, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, "Ingress", args.name)
        self.backend.patch_resource(args.namespace, "Ingress", args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "Ingress",
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_pvc(self, args: PatchPvcInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_pvc", args.model_dump()))
        spec: Dict[str, Any] = {}
        if args.storage_request is not None:
            spec["resources"] = {"requests": {"storage": args.storage_request}}
        if args.storage_class_name is not None:
            spec["storageClassName"] = args.storage_class_name
        patch_body = {"spec": spec}
        self.backend.patch_resource(args.namespace, "PersistentVolumeClaim", args.name, patch_body, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, "PersistentVolumeClaim", args.name)
        self.backend.patch_resource(args.namespace, "PersistentVolumeClaim", args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "PersistentVolumeClaim",
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_rbac_role(self, args: PatchRbacRoleInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_rbac_role", args.model_dump()))
        patch_body = {
            "rules": [
                {"apiGroups": r.api_groups, "resources": r.resources, "verbs": r.verbs}
                for r in args.rules
            ]
        }
        self.backend.patch_resource(args.namespace, "Role", args.name, patch_body, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, "Role", args.name)
        self.backend.patch_resource(args.namespace, "Role", args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "Role",
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_cluster_role(self, args: PatchClusterRoleInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_cluster_role", args.model_dump()))
        patch_body = {
            "rules": [
                {"apiGroups": r.api_groups, "resources": r.resources, "verbs": r.verbs}
                for r in args.rules
            ]
        }
        self.backend.patch_resource("_cluster", "ClusterRole", args.name, patch_body, dry_run=True)
        snap_id = self._capture_snapshot("_cluster", "ClusterRole", args.name)
        self.backend.patch_resource("_cluster", "ClusterRole", args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "ClusterRole",
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_cronjob(self, args: PatchCronJobInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_cronjob", args.model_dump()))
        current = self.backend.get_resource(args.namespace, "CronJob", args.name)
        updated = copy.deepcopy(current)
        spec = updated.setdefault("spec", {})
        if args.suspend is not None:
            spec["suspend"] = args.suspend

        job_spec = spec.setdefault("jobTemplate", {}).setdefault("spec", {})
        if args.active_deadline_seconds is not None:
            job_spec["activeDeadlineSeconds"] = args.active_deadline_seconds

        pod_spec = job_spec.setdefault("template", {}).setdefault("spec", {})
        containers = list(pod_spec.get("containers") or [])
        init_containers = list(pod_spec.get("initContainers") or [])

        if args.convert_sidecar_to_native_init:
            moved = [c for c in containers if c.get("name") == args.convert_sidecar_to_native_init]
            containers = [c for c in containers if c.get("name") != args.convert_sidecar_to_native_init]
            init_containers = [
                c for c in init_containers if c.get("name") != args.convert_sidecar_to_native_init
            ]
            for sc in moved:
                sc_copy = copy.deepcopy(sc)
                sc_copy["restartPolicy"] = "Always"
                init_containers.append(sc_copy)
            pod_spec["containers"] = containers
            pod_spec["initContainers"] = init_containers
        elif args.remove_container:
            pod_spec["containers"] = [c for c in containers if c.get("name") != args.remove_container]

        # Full replace avoids Kubernetes Strategic Merge Patch leaving duplicate container names (HTTP 422)
        self.backend.replace_resource(args.namespace, "CronJob", args.name, updated, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, "CronJob", args.name)
        self.backend.replace_resource(args.namespace, "CronJob", args.name, updated, dry_run=False)
        return {
            "status": "patched",
            "kind": "CronJob",
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_resource_quota(self, args: PatchResourceQuotaInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_resource_quota", args.model_dump()))
        snap_id = self._capture_snapshot(args.namespace, "ResourceQuota", args.name)
        if args.delete_quota:
            self.backend.delete_resource(args.namespace, "ResourceQuota", args.name)
            return {
                "status": "deleted",
                "kind": "ResourceQuota",
                "namespace": args.namespace,
                "name": args.name,
                "snapshot_id": snap_id,
            }
        patch_body = {"spec": {"hard": dict(args.hard_limits or {})}}
        self.backend.patch_resource(args.namespace, "ResourceQuota", args.name, patch_body, dry_run=True)
        self.backend.patch_resource(args.namespace, "ResourceQuota", args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": "ResourceQuota",
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def clear_finalizers(self, args: ClearFinalizersInput) -> Dict[str, Any]:
        self.calls.append(("k8s.clear_finalizers", args.model_dump()))
        patch_body = {"metadata": {"finalizers": []}}
        self.backend.patch_resource(args.namespace, args.kind, args.name, patch_body, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, args.kind, args.name)
        self.backend.patch_resource(args.namespace, args.kind, args.name, patch_body, dry_run=False)
        return {
            "status": "finalizers_cleared",
            "kind": args.kind,
            "namespace": args.namespace,
            "name": args.name,
            "snapshot_id": snap_id,
        }

    def patch_webhook(self, args: PatchWebhookInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_webhook", args.model_dump()))
        snap_id = self._capture_snapshot("_cluster", args.kind, args.name)
        if args.delete_webhook:
            self.backend.delete_resource("_cluster", args.kind, args.name)
            return {
                "status": "deleted",
                "kind": args.kind,
                "name": args.name,
                "snapshot_id": snap_id,
            }
        current = self.backend.get_resource("_cluster", args.kind, args.name)
        webhooks = copy.deepcopy(current.get("webhooks", []))
        updated = False
        for wh in webhooks:
            if wh.get("name") == args.webhook_name:
                if args.timeout_seconds is not None:
                    wh["timeoutSeconds"] = args.timeout_seconds
                if args.failure_policy is not None:
                    wh["failurePolicy"] = args.failure_policy
                updated = True
        if not updated:
            webhooks.append(
                {
                    "name": args.webhook_name,
                    **({"timeoutSeconds": args.timeout_seconds} if args.timeout_seconds is not None else {}),
                    **({"failurePolicy": args.failure_policy} if args.failure_policy is not None else {}),
                }
            )
        patch_body = {"webhooks": webhooks}
        self.backend.patch_resource("_cluster", args.kind, args.name, patch_body, dry_run=True)
        self.backend.patch_resource("_cluster", args.kind, args.name, patch_body, dry_run=False)
        return {
            "status": "patched",
            "kind": args.kind,
            "name": args.name,
            "webhook_name": args.webhook_name,
            "snapshot_id": snap_id,
        }

    def rollout_restart(self, args: RolloutRestartInput) -> Dict[str, Any]:
        self.calls.append(("k8s.rollout_restart", args.model_dump()))
        patch_body = {
            "spec": {
                "template": {
                    "metadata": {"annotations": {"opspg.io/restarted-at": uuid.uuid4().hex[:8]}}
                }
            }
        }
        self.backend.patch_resource(args.namespace, "Deployment", args.deployment, patch_body, dry_run=True)
        snap_id = self._capture_snapshot(args.namespace, "Deployment", args.deployment)
        self.backend.patch_resource(args.namespace, "Deployment", args.deployment, patch_body, dry_run=False)
        return {
            "status": "restarted",
            "namespace": args.namespace,
            "deployment": args.deployment,
            "snapshot_id": snap_id,
        }

    def delete_pod(self, args: DeletePodInput) -> Dict[str, Any]:
        self.calls.append(("k8s.delete_pod", args.model_dump()))
        return self.backend.delete_pod(args.namespace, args.pod_name)

    def restore_snapshot(self, args: RestoreSnapshotInput) -> Dict[str, Any]:
        self.calls.append(("k8s.restore_snapshot", args.model_dump()))
        snap_id = args.snapshot_id
        if not snap_id:
            target_name = args.deployment or args.name
            if target_name:
                snap_id = (
                    self.latest_snapshot_by_resource.get((args.namespace, target_name))
                    or self.latest_snapshot_by_resource.get(("_cluster", target_name))
                )
        if not snap_id or snap_id not in self.snapshots:
            raise KeyError(f"Snapshot not found for rollback (snapshot_id={snap_id})")

        snap = self.snapshots[snap_id]
        manifest = copy.deepcopy(snap["manifest"])
        if snap["kind"] in {"Deployment", "CronJob", "ResourceQuota"}:
            try:
                live = self.backend.get_resource(snap["namespace"], snap["kind"], snap["name"])
                live_rv = (live.get("metadata") or {}).get("resourceVersion")
                if live_rv and isinstance(manifest.get("metadata"), dict):
                    manifest["metadata"]["resourceVersion"] = live_rv
                self.backend.replace_resource(
                    snap["namespace"],
                    snap["kind"],
                    snap["name"],
                    manifest,
                    dry_run=False,
                )
            except KeyError:
                self.backend.patch_resource(
                    snap["namespace"],
                    snap["kind"],
                    snap["name"],
                    manifest,
                    dry_run=False,
                )
        else:
            if isinstance(manifest.get("metadata"), dict):
                manifest["metadata"].pop("resourceVersion", None)
            self.backend.patch_resource(
                snap["namespace"],
                snap["kind"],
                snap["name"],
                manifest,
                dry_run=False,
            )
        return {
            "status": "restored",
            "snapshot_id": snap_id,
            "kind": snap["kind"],
            "namespace": snap["namespace"],
            "name": snap["name"],
        }
