from __future__ import annotations

import copy
import re
import uuid
from typing import Any, Dict, List, Literal, Optional, Protocol
from pydantic import BaseModel, Field, field_validator

SAFE_K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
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
]


def _validate_k8s_name(value: str) -> str:
    if not SAFE_K8S_NAME.match(value):
        raise ValueError(f"Invalid Kubernetes identifier (possible injection): '{value}'")
    return value


def _validate_selector(value: str) -> str:
    if not SAFE_LABEL_SELECTOR.match(value):
        raise ValueError(f"Invalid Kubernetes selector: '{value}'")
    return value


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


class PatchDeploymentInput(BaseModel):
    namespace: str = Field(default="default")
    deployment: str
    replicas: Optional[int] = Field(default=None, ge=0, le=100)
    container: Optional[str] = Field(default=None)
    image: Optional[str] = Field(default=None)
    env_updates: Dict[str, str] = Field(default_factory=dict)
    limits: Optional[ResourceLimitsSpec] = Field(default=None)
    requests: Optional[ResourceLimitsSpec] = Field(default=None)

    @field_validator("namespace", "deployment")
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
            if ns == namespace and k == kind:
                results.append({"name": name, "namespace": ns, "kind": k, **copy.deepcopy(obj)})
        return results

    def get_resource(self, namespace: str, kind: str, name: str) -> Dict[str, Any]:
        key = (namespace, kind, name)
        if key not in self.resources:
            raise KeyError(f"{kind} '{namespace}/{name}' not found")
        return copy.deepcopy(self.resources[key])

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
        if key not in self.resources:
            raise KeyError(f"{kind} '{namespace}/{name}' not found")
        if dry_run:
            return {"dry_run": "ok", "kind": kind, "name": name}
        self._deep_merge(self.resources[key], patch_body)
        self.patch_history.append(
            {"namespace": namespace, "kind": kind, "name": name, "patch": copy.deepcopy(patch_body)}
        )
        return copy.deepcopy(self.resources[key])

    def delete_pod(self, namespace: str, pod_name: str) -> Dict[str, Any]:
        key = (namespace, "Pod", pod_name)
        if key in self.resources:
            del self.resources[key]
        return {"deleted": pod_name, "namespace": namespace}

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
        self._api_client = client.ApiClient()

    def _to_dict(self, obj: Any) -> Dict[str, Any]:
        return self._api_client.sanitize_for_serialization(obj)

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
        else:
            raise ValueError(f"Unsupported resource kind: {kind}")
        return [
            {
                "name": item.metadata.name,
                "namespace": item.metadata.namespace,
                "kind": kind,
                "status": self._to_dict(getattr(item, "status", {})),
            }
            for item in items
        ]

    def get_resource(self, namespace: str, kind: str, name: str) -> Dict[str, Any]:
        if kind == "Pod":
            obj = self.core_v1.read_namespaced_pod(name, namespace)
        elif kind == "Deployment":
            obj = self.apps_v1.read_namespaced_deployment(name, namespace)
        elif kind == "StatefulSet":
            obj = self.apps_v1.read_namespaced_stateful_set(name, namespace)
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
        else:
            raise ValueError(f"Unsupported resource kind: {kind}")
        return self._to_dict(obj)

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
        elif kind == "ConfigMap":
            obj = self.core_v1.patch_namespaced_config_map(name, namespace, patch_body, **kw)
        elif kind == "Service":
            obj = self.core_v1.patch_namespaced_service(name, namespace, patch_body, **kw)
        else:
            raise ValueError(f"Unsupported patch kind: {kind}")
        return self._to_dict(obj)

    def delete_pod(self, namespace: str, pod_name: str) -> Dict[str, Any]:
        self.core_v1.delete_namespaced_pod(pod_name, namespace)
        return {"deleted": pod_name, "namespace": namespace}


class LiveK8sAdapter:
    """Zero-shell typed Kubernetes adapter with server-side dry-run and automatic rollback snapshots."""

    def __init__(self, backend: K8sClusterBackend, max_log_chars: int = 2400) -> None:
        self.backend = backend
        self.max_log_chars = max_log_chars
        self.snapshots: Dict[str, Dict[str, Any]] = {}
        self.latest_snapshot_by_resource: Dict[tuple[str, str], str] = {}
        self.calls: List[tuple[str, Dict[str, Any]]] = []

    def list_resources(self, args: ListResourcesInput) -> Dict[str, Any]:
        self.calls.append(("k8s.list_resources", args.model_dump()))
        items = self.backend.list_resources(args.namespace, args.kind, args.label_selector)
        return {"namespace": args.namespace, "kind": args.kind, "count": len(items), "items": items[:30]}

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

    def patch_deployment(self, args: PatchDeploymentInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_deployment", args.model_dump()))
        patch_body: Dict[str, Any] = {"spec": {}}
        if args.replicas is not None:
            patch_body["spec"]["replicas"] = args.replicas

        container_patch: Dict[str, Any] = {}
        if args.image is not None:
            container_patch["image"] = args.image
        if args.env_updates:
            container_patch["env"] = [{"name": k, "value": v} for k, v in args.env_updates.items()]
        if args.limits or args.requests:
            resources: Dict[str, Any] = {}
            if args.limits:
                resources["limits"] = args.limits.model_dump(exclude_none=True)
            if args.requests:
                resources["requests"] = args.requests.model_dump(exclude_none=True)
            container_patch["resources"] = resources

        if container_patch:
            container_patch["name"] = args.container or args.deployment
            patch_body["spec"]["template"] = {"spec": {"containers": [container_patch]}}

        # Validate with server-side dry-run BEFORE mutating live state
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
                snap_id = self.latest_snapshot_by_resource.get((args.namespace, target_name))
        if not snap_id or snap_id not in self.snapshots:
            raise KeyError(f"Snapshot not found for rollback (snapshot_id={snap_id})")

        snap = self.snapshots[snap_id]
        self.backend.patch_resource(
            snap["namespace"],
            snap["kind"],
            snap["name"],
            snap["manifest"],
            dry_run=False,
        )
        return {
            "status": "restored",
            "snapshot_id": snap_id,
            "kind": snap["kind"],
            "namespace": snap["namespace"],
            "name": snap["name"],
        }
