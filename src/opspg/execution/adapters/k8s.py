from __future__ import annotations
import re
from typing import Any, Dict
from pydantic import BaseModel, Field, field_validator

SAFE_K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


def _validate_k8s_ident(v: str) -> str:
    if not SAFE_K8S_NAME.match(v):
        raise ValueError(f"Invalid Kubernetes identifier (possible injection): '{v}'")
    return v


class GetPodsInput(BaseModel):
    namespace: str = Field(default="production")

    @field_validator("namespace")
    @classmethod
    def check_ns(cls, v: str) -> str:
        return _validate_k8s_ident(v)


class PatchRateLimitInput(BaseModel):
    namespace: str = Field(default="production")
    deployment: str = Field(default="api-gateway")
    rps_limit: int = Field(default=2000, ge=100, le=100000)

    @field_validator("namespace", "deployment")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_ident(v)


class RollbackRateLimitInput(BaseModel):
    namespace: str = Field(default="production")
    deployment: str = Field(default="api-gateway")

    @field_validator("namespace", "deployment")
    @classmethod
    def check_idents(cls, v: str) -> str:
        return _validate_k8s_ident(v)


class K8sAdapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Dict[str, Any]]] = []

    def get_pods(self, args: GetPodsInput) -> Dict[str, Any]:
        self.calls.append(("k8s.get_pods", args.model_dump()))
        return {"namespace": args.namespace, "healthy_pods": 3}

    def patch_rate_limit(self, args: PatchRateLimitInput) -> Dict[str, Any]:
        self.calls.append(("k8s.patch_rate_limit", args.model_dump()))
        return {"status": "rate_limit_applied", "rps_limit": args.rps_limit}

    def rollback_rate_limit(self, args: RollbackRateLimitInput) -> Dict[str, Any]:
        self.calls.append(("k8s.rollback_rate_limit", args.model_dump()))
        return {"status": "rate_limit_reverted"}
