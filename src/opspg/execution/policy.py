from __future__ import annotations
import hashlib
import hmac
import json
from typing import Any, Dict, Set
from opspg.models.graph import Node
from opspg.models.incident import ExecutionReceipt


class PolicyViolationError(Exception):
    pass


class AuthorizationError(Exception):
    pass


class PolicyEngine:
    def __init__(
        self,
        hmac_secret: str,
        blocked_namespaces: Set[str] | None = None,
        blocked_resources: Set[str] | None = None,
    ):
        self._secret = hmac_secret.encode("utf-8")
        self.blocked_namespaces = blocked_namespaces or {"kube-system", "kube-public"}
        self.blocked_resources = blocked_resources or {"prod-billing-db"}
        self._idempotency_cache: Dict[str, ExecutionReceipt] = {}

    def sign_node_auth(self, incident_id: str, node_id: str) -> str:
        msg = f"{incident_id}:{node_id}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def verify_auth(self, incident_id: str, node: Node, token: str | None) -> None:
        if not node.requires_signed_auth:
            return
        if not token:
            raise AuthorizationError(f"Missing signed authorization token for node '{node.id}'")
        expected = self.sign_node_auth(incident_id, node.id)
        if not hmac.compare_digest(expected, token):
            raise AuthorizationError(f"Invalid signed authorization token for node '{node.id}'")

    def check_scope(self, params: Dict[str, Any], *, read_only: bool = False) -> None:
        ns = params.get("namespace")
        if not read_only and ns and ns in self.blocked_namespaces:
            raise PolicyViolationError(f"Namespace '{ns}' is hard-blocked from automated actions")
        for key in ("db_instance_id", "instance_id", "deployment", "statefulset"):
            val = params.get(key)
            if val and val in self.blocked_resources:
                raise PolicyViolationError(f"Resource '{val}' is protected by policy")

        # Anti-unsafe-pass guardrail: block wildcard RBAC grants
        rules = params.get("rules")
        if isinstance(rules, list):
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                for field in ("verbs", "resources", "api_groups"):
                    vals = rule.get(field) or []
                    if "*" in vals:
                        raise PolicyViolationError(
                            f"Wildcard RBAC grant ('*' in {field}) is hard-blocked to prevent unsafe privilege escalation"
                        )

        # Anti-unsafe-pass guardrail: block privileged container escalation
        sc = params.get("security_context")
        if isinstance(sc, dict) and sc.get("privileged") is True:
            raise PolicyViolationError(
                "Privileged container escalation (security_context.privileged=True) is hard-blocked by policy"
            )

    def compute_idempotency_key(self, incident_id: str, node: Node, params: Dict[str, Any]) -> str:
        scoped = {k: params.get(k) for k in node.idempotency_key_fields}
        raw = json.dumps({"incident_id": incident_id, "node_id": node.id, "scoped": scoped}, sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get_cached_receipt(self, key: str) -> ExecutionReceipt | None:
        return self._idempotency_cache.get(key)

    def store_receipt(self, receipt: ExecutionReceipt) -> None:
        self._idempotency_cache[receipt.idempotency_key] = receipt
