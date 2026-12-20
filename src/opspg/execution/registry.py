from __future__ import annotations
from typing import Any, Callable, Dict, Tuple, Type
from pydantic import BaseModel
from opspg.execution.adapters.aws import AwsAdapter, CheckRdsCpuInput, Ec2RebootInput
from opspg.execution.adapters.k8s import (
    GetPodsInput,
    K8sAdapter,
    PatchRateLimitInput,
    RollbackRateLimitInput,
)


class AdapterRegistry:
    """Zero-shell typed SDK handler registry with Pydantic argument validation."""

    def __init__(self, k8s: K8sAdapter | None = None, aws: AwsAdapter | None = None):
        self.k8s = k8s or K8sAdapter()
        self.aws = aws or AwsAdapter()
        self._handlers: Dict[str, Tuple[Type[BaseModel], Callable[[Any], Dict[str, Any]]]] = {
            "k8s.get_pods": (GetPodsInput, self.k8s.get_pods),
            "k8s.patch_rate_limit": (PatchRateLimitInput, self.k8s.patch_rate_limit),
            "k8s.rollback_rate_limit": (RollbackRateLimitInput, self.k8s.rollback_rate_limit),
            "aws.check_rds_cpu": (CheckRdsCpuInput, self.aws.check_rds_cpu),
            "aws.ec2_reboot": (Ec2RebootInput, self.aws.ec2_reboot),
        }

    def execute(self, handler_key: str, raw_params: Dict[str, Any]) -> Dict[str, Any]:
        if handler_key not in self._handlers:
            raise KeyError(f"Unregistered SDK handler: '{handler_key}'")
        schema_cls, fn = self._handlers[handler_key]
        validated = schema_cls.model_validate(raw_params)
        return fn(validated)
