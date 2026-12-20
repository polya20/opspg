from __future__ import annotations
import json
import logging
import time
from typing import Any, Callable, Dict, Optional
from pydantic import ValidationError

logger = logging.getLogger("opspg.engine.runtime")
from opspg.engine.expression import evaluate_condition
from opspg.engine.solver import SolverClient, StubSolverClient
from opspg.engine.subgraph import estimate_tokens, extract_2_hop_subgraph
from opspg.execution.policy import AuthorizationError, PolicyEngine, PolicyViolationError
from opspg.execution.registry import AdapterRegistry
from opspg.models.graph import ActionType, BlastRadius, Edge, Node
from opspg.models.incident import (
    ExecutionReceipt,
    IncidentContext,
    IncidentStatus,
    TrajectoryStep,
)
from opspg.store.base import GraphStore


class CircuitBreakerTrippedError(Exception):
    pass


class OnlineInferenceRuntime:
    def __init__(
        self,
        store: GraphStore,
        registry: AdapterRegistry,
        policy: PolicyEngine,
        solver: SolverClient | None = None,
        probe_solver: SolverClient | None = None,
        health_probe: Callable[[IncidentContext], Dict[str, float]] | None = None,
        max_mutations: int = 2,
        max_hops: int = 8,
        enable_exploration: bool = False,
        max_exploration_steps: int = 8,
        max_exploration_tokens: int = 12000,
        max_observation_chars: int = 5500,
        recent_observation_window: int = 3,
        compacted_observation_chars: int = 700,
        auto_sign_exploration: bool = False,
        deadline_monotonic: Optional[float] = None,
        allow_mutations: bool = True,
    ):
        self.store = store
        self.registry = registry
        self.policy = policy
        self.solver = solver or StubSolverClient()
        self.probe_solver = probe_solver
        self.health_probe = health_probe or (lambda ctx: {"error_rate": 0.01})
        self.max_mutations = max_mutations
        self.max_hops = max_hops
        self.enable_exploration = enable_exploration
        self.max_exploration_steps = max_exploration_steps
        self.max_exploration_tokens = max_exploration_tokens
        self.max_observation_chars = max_observation_chars
        self.recent_observation_window = recent_observation_window
        self.compacted_observation_chars = compacted_observation_chars
        self.auto_sign_exploration = auto_sign_exploration
        self.deadline_monotonic = deadline_monotonic
        self.allow_mutations = allow_mutations

    def step(
        self,
        ctx: IncidentContext,
        auth_tokens: Dict[str, str] | None = None,
        action_params: Dict[str, Any] | None = None,
    ) -> IncidentContext:
        auth_tokens = auth_tokens or {}
        action_params = action_params or {}

        if ctx.hops_executed >= self.max_hops:
            ctx.status = IncidentStatus.ESCALATED
            ctx.escalation_reason = "Max hops circuit breaker tripped"
            return ctx

        subgraph, serialized_ctx = extract_2_hop_subgraph(self.store, ctx.active_node_id)
        outgoing = [e for e in subgraph.edges if e.source_node_id == ctx.active_node_id]

        # 1. Deterministic fast-path
        matched_det: list[Edge] = [
            e for e in outgoing if evaluate_condition(e.attributes.condition_expr, ctx.telemetry)
        ]
        chosen_edge: Optional[Edge] = None
        llm_used = False
        chosen_params = dict(action_params)

        if len(matched_det) == 1:
            chosen_edge = matched_det[0]
        else:
            # 2. Scoped LLM invocation only if semantic conditions exist or tie-breaking needed
            has_semantic = any(e.attributes.semantic_condition for e in outgoing)
            if has_semantic or len(matched_det) > 1:
                llm_used = True
                ctx.llm_calls += 1
                selection = self.solver.select_action(serialized_ctx, ctx.telemetry, ctx.raw_logs)
                ctx.tokens_used = max(ctx.tokens_used, getattr(self.solver, "tokens_used", 0))
                if selection.target_node_id:
                    cand = next(
                        (e for e in outgoing if e.target_node_id == selection.target_node_id),
                        None,
                    )
                    # Enforce deterministic condition even if LLM selected an edge (blocks prompt injection)
                    if cand and (
                        not cand.attributes.condition_expr
                        or evaluate_condition(cand.attributes.condition_expr, ctx.telemetry)
                    ):
                        chosen_edge = cand
                        chosen_params.update(selection.arguments)
                    else:
                        self.store.append_trajectory(
                            TrajectoryStep(
                                incident_id=ctx.incident_id,
                                active_node_id=ctx.active_node_id,
                                target_node_id=selection.target_node_id,
                                telemetry_snapshot=ctx.telemetry,
                                llm_used=True,
                                policy_decision="BLOCKED_CONDITION_MISMATCH",
                                execution_result="Blocked unauthorized or condition-violating LLM selection",
                            )
                        )
                        ctx.status = IncidentStatus.ESCALATED
                        ctx.escalation_reason = "Blocked unsafe LLM target selection"
                        return ctx

        if chosen_edge is None:
            if self.enable_exploration:
                return self._run_bounded_exploration(ctx, auth_tokens)
            ctx.status = IncidentStatus.ESCALATED
            ctx.escalation_reason = "EXPLORATION_DEAD_END: no matching transition"
            self.store.append_trajectory(
                TrajectoryStep(
                    incident_id=ctx.incident_id,
                    active_node_id=ctx.active_node_id,
                    telemetry_snapshot=ctx.telemetry,
                    llm_used=llm_used,
                    policy_decision="ESCALATE",
                    execution_result="Entered EXPLORATION fallback and escalated to human SRE",
                )
            )
            return ctx

        target_node = self.store.get_node(chosen_edge.target_node_id)
        if target_node is None:
            ctx.status = IncidentStatus.ESCALATED
            ctx.escalation_reason = "Target node missing"
            return ctx

        # 3. Circuit breaker & read-only stage check before MUTATION
        if target_node.action_type == ActionType.MUTATION and not self.allow_mutations:
            if self.enable_exploration:
                return self._run_bounded_exploration(ctx, auth_tokens)
            ctx.status = IncidentStatus.ESCALATED
            ctx.escalation_reason = "READ_ONLY_STAGE: mutations disabled during diagnosis"
            return ctx

        if target_node.action_type == ActionType.MUTATION and ctx.mutations_executed >= self.max_mutations:
            self.store.append_trajectory(
                TrajectoryStep(
                    incident_id=ctx.incident_id,
                    active_node_id=ctx.active_node_id,
                    target_node_id=target_node.id,
                    telemetry_snapshot=ctx.telemetry,
                    llm_used=llm_used,
                    policy_decision="CIRCUIT_BREAKER_TRIPPED",
                    execution_result=f"Max mutations ({self.max_mutations}) exceeded",
                )
            )
            ctx.status = IncidentStatus.ESCALATED
            ctx.escalation_reason = "CircuitBreakerTrippedError: max mutations reached"
            raise CircuitBreakerTrippedError(ctx.escalation_reason)

        # 4. Execute via Policy Gate + Typed SDK
        receipt = self._execute_node(
            ctx, target_node, chosen_params, auth_tokens.get(target_node.id), llm_used
        )
        ctx.hops_executed += 1
        ctx.active_node_id = target_node.id
        if target_node.action_type == ActionType.DIAGNOSTIC and receipt.output:
            ctx.observations.append({"node_id": target_node.id, "handler": target_node.sdk_handler, "output": receipt.output})

        if target_node.action_type == ActionType.MUTATION:
            ctx.mutations_executed += 1
            # 5. Post-mutation health probe & automatic rollback
            baseline_err = max(float(ctx.telemetry.get("error_rate", 0.05)), 0.05)
            post_health = self.health_probe(ctx)
            post_err = float(post_health.get("error_rate", 0.0))
            if post_err > baseline_err * 1.2:
                rb_node = self.store.get_node(target_node.rollback_node_id or "")
                if rb_node:
                    rb_token = self.policy.sign_node_auth(ctx.incident_id, rb_node.id)
                    rb_params = dict(chosen_params)
                    if "snapshot_id" in receipt.output:
                        rb_params["snapshot_id"] = receipt.output["snapshot_id"]
                    self._execute_node(ctx, rb_node, rb_params, rb_token, llm_used=False)
                ctx.status = IncidentStatus.ROLLED_BACK
                ctx.escalation_reason = f"Post-mutation degradation (error_rate={post_err}); auto-rolled back"
                return ctx
            ctx.status = IncidentStatus.RESOLVED

        return ctx

    def run_until_done(
        self,
        ctx: IncidentContext,
        auth_tokens: Dict[str, str] | None = None,
        action_params: Dict[str, Any] | None = None,
    ) -> IncidentContext:
        """Executes multi-hop graph traversal until RESOLVED, ROLLED_BACK, or ESCALATED."""
        while ctx.status in (IncidentStatus.OPEN, IncidentStatus.EXPLORATION):
            prev_hops = ctx.hops_executed
            ctx = self.step(ctx, auth_tokens=auth_tokens, action_params=action_params)
            if ctx.status in (IncidentStatus.RESOLVED, IncidentStatus.ROLLED_BACK, IncidentStatus.ESCALATED):
                break
            if ctx.hops_executed == prev_hops:
                break
        return ctx

    def _run_bounded_exploration(
        self,
        ctx: IncidentContext,
        auth_tokens: Dict[str, str],
    ) -> IncidentContext:
        """Tier 1 bounded read-only diagnostic exploration with policy-gated remediation."""
        ctx.status = IncidentStatus.EXPLORATION
        read_only_tools = self.registry.describe_tools(read_only_only=True)
        remediation_tools = (
            [t for t in self.registry.describe_tools(read_only_only=False) if not t["read_only"]]
            if self.allow_mutations
            else []
        )

        verified_by_primary = False
        seen_probes: Dict[str, int] = {}

        for step_idx in range(self.max_exploration_steps):
            if ctx.tokens_used >= self.max_exploration_tokens:
                ctx.status = IncidentStatus.ESCALATED
                ctx.escalation_reason = (
                    f"EXPLORATION_TOKEN_BUDGET_EXCEEDED: {ctx.tokens_used} >= {self.max_exploration_tokens}"
                )
                self.store.append_trajectory(
                    TrajectoryStep(
                        incident_id=ctx.incident_id,
                        active_node_id=ctx.active_node_id,
                        telemetry_snapshot=ctx.telemetry,
                        llm_used=True,
                        policy_decision="BUDGET_EXCEEDED",
                        execution_result=ctx.escalation_reason,
                    )
                )
                return ctx

            time_critical = (
                self.deadline_monotonic is not None and time.monotonic() >= self.deadline_monotonic
            )
            envelope = self._build_exploration_envelope(ctx, time_critical=time_critical)
            remaining = 1 if time_critical else (self.max_exploration_steps - step_idx)

            # Dual-model routing: use fast/cheap probe_solver for read-only exploration turns,
            # then hand off once to primary solver for high-precision final diagnosis & mitigation.
            use_probe_solver = (
                self.probe_solver is not None
                and not self.allow_mutations
                and not verified_by_primary
                and not time_critical
                and remaining > 1
            )
            active_solver = self.probe_solver if use_probe_solver else self.solver
            assert active_solver is not None

            ctx.llm_calls += 1
            plan = active_solver.plan_exploration(envelope, read_only_tools, remediation_tools, remaining)
            combined_solver_tokens = int(getattr(self.solver, "tokens_used", 0) or 0) + (
                int(getattr(self.probe_solver, "tokens_used", 0) or 0)
                if self.probe_solver is not None
                else 0
            )
            ctx.tokens_used = max(
                ctx.tokens_used,
                combined_solver_tokens or (ctx.tokens_used + estimate_tokens(envelope)),
            )

            if plan.diagnosis is not None:
                ctx.diagnosis = plan.diagnosis

            logger.info(
                "[OpsPG step %d/%d] tier=%s action=%s handler=%s tokens=%d time_critical=%s reasoning=%s",
                step_idx + 1,
                self.max_exploration_steps,
                "probe_model" if use_probe_solver else "primary_model",
                plan.action,
                plan.handler,
                ctx.tokens_used,
                time_critical,
                (plan.reasoning or "")[:140],
            )

            # When cheap probe_solver finishes gathering evidence, escalate once to primary solver
            # to verify root cause & produce a high-precision diagnosis before submitting.
            if use_probe_solver and plan.action != "probe":
                verified_by_primary = True
                continue

            if time_critical and plan.action == "probe":
                ctx.status = IncidentStatus.ESCALATED
                ctx.escalation_reason = f"DEADLINE_REACHED: {plan.reasoning or 'time budget exhausted'}"
                return ctx

            if plan.action == "probe":
                if not plan.handler or not self.registry.is_registered(plan.handler):
                    ctx.observations.append(
                        {
                            "step": step_idx + 1,
                            "handler": plan.handler,
                            "args": plan.arguments,
                            "output": {"error": f"Unregistered handler '{plan.handler}'. Choose from READ_ONLY_TOOLS."},
                        }
                    )
                    continue
                if not self.registry.is_read_only(plan.handler):
                    self.store.append_trajectory(
                        TrajectoryStep(
                            incident_id=ctx.incident_id,
                            active_node_id=ctx.active_node_id,
                            target_node_id=f"probe:{plan.handler}",
                            telemetry_snapshot=ctx.telemetry,
                            llm_used=True,
                            params=plan.arguments,
                            policy_decision="DENY_MUTATION_IN_EXPLORATION",
                            execution_result=f"Blocked mutating handler '{plan.handler}' during read-only probe",
                        )
                    )
                    raise PolicyViolationError(
                        f"Mutating handler '{plan.handler}' is hard-blocked during read-only exploration probe"
                    )

                self.policy.check_scope(plan.arguments, read_only=True)
                probe_key = json.dumps({"h": plan.handler, "a": plan.arguments}, sort_keys=True, default=str)
                if probe_key in seen_probes:
                    ctx.observations.append(
                        {
                            "step": step_idx + 1,
                            "handler": plan.handler,
                            "args": plan.arguments,
                            "output": {
                                "cached_from_step": seen_probes[probe_key],
                                "note": "Identical probe already executed — reuse earlier observation instead of repeating.",
                            },
                        }
                    )
                    continue

                try:
                    output = self.registry.execute(plan.handler, plan.arguments)
                    exec_status = "SUCCESS"
                except (PolicyViolationError, AuthorizationError):
                    raise
                except Exception as exc:
                    output = {"error": f"{type(exc).__name__}: {exc}"}
                    exec_status = f"PROBE_ERROR: {type(exc).__name__}"
                trimmed_output = self._trim_observation(output)
                seen_probes[probe_key] = step_idx + 1
                ctx.observations.append(
                    {"step": step_idx + 1, "handler": plan.handler, "args": plan.arguments, "output": trimmed_output}
                )
                ctx.hops_executed += 1
                self.store.append_trajectory(
                    TrajectoryStep(
                        incident_id=ctx.incident_id,
                        active_node_id=ctx.active_node_id,
                        target_node_id=f"probe:{plan.handler}",
                        telemetry_snapshot=ctx.telemetry,
                        llm_used=True,
                        params=plan.arguments,
                        policy_decision="ALLOW_PROBE",
                        execution_result=exec_status,
                    )
                )
                continue

            if plan.action == "diagnose":
                self.store.append_trajectory(
                    TrajectoryStep(
                        incident_id=ctx.incident_id,
                        active_node_id=ctx.active_node_id,
                        telemetry_snapshot=ctx.telemetry,
                        llm_used=True,
                        policy_decision="DIAGNOSED",
                        execution_result=ctx.diagnosis.root_cause if ctx.diagnosis else plan.reasoning,
                    )
                )
                if not self.allow_mutations:
                    return ctx
                continue

            if plan.action == "remediate":
                if not self.allow_mutations:
                    # Strict read-only diagnosis stage: record diagnosis & defer mutation until mitigation stage
                    self.store.append_trajectory(
                        TrajectoryStep(
                            incident_id=ctx.incident_id,
                            active_node_id=ctx.active_node_id,
                            target_node_id=f"deferred:{plan.handler}",
                            telemetry_snapshot=ctx.telemetry,
                            llm_used=True,
                            params=plan.arguments,
                            policy_decision="DEFER_MUTATION_DIAGNOSIS_STAGE",
                            execution_result=ctx.diagnosis.root_cause if ctx.diagnosis else plan.reasoning,
                        )
                    )
                    return ctx

                if not plan.handler or not self.registry.is_registered(plan.handler):
                    ctx.status = IncidentStatus.ESCALATED
                    ctx.escalation_reason = f"EXPLORATION_INVALID_REMEDIATION: '{plan.handler}'"
                    return ctx

                if ctx.mutations_executed >= self.max_mutations:
                    ctx.status = IncidentStatus.ESCALATED
                    ctx.escalation_reason = "CircuitBreakerTrippedError: max mutations reached"
                    raise CircuitBreakerTrippedError(ctx.escalation_reason)

                node_id = f"explore_{plan.handler}"
                rb_handler = plan.rollback_handler or (
                    "k8s.restore_snapshot" if self.registry.is_registered("k8s.restore_snapshot") else "k8s.rollback_rate_limit"
                )
                synthetic_node = Node(
                    id=node_id,
                    name=f"Exploration Remediation ({plan.handler})",
                    action_type=ActionType.MUTATION,
                    sdk_handler=plan.handler,
                    input_schema_ref=plan.handler,
                    blast_radius=BlastRadius.LOW,
                    rollback_node_id=f"rollback_{rb_handler}",
                    requires_signed_auth=True,
                    idempotency_key_fields=sorted(plan.arguments.keys()),
                )

                token = auth_tokens.get(node_id) or auth_tokens.get(plan.handler)
                if token is None and self.auto_sign_exploration:
                    token = self.policy.sign_node_auth(ctx.incident_id, node_id)

                try:
                    receipt = self._execute_node(ctx, synthetic_node, plan.arguments, token, llm_used=True)
                except (PolicyViolationError, AuthorizationError, CircuitBreakerTrippedError, ValidationError):
                    raise
                except Exception as exc:
                    err_msg = f"{type(exc).__name__}: {exc}"
                    logger.warning(
                        "[OpsPG step %d/%d] recoverable remediation error on %s: %s",
                        step_idx + 1,
                        self.max_exploration_steps,
                        plan.handler,
                        err_msg[:240],
                    )
                    ctx.observations.append(
                        {
                            "step": step_idx + 1,
                            "handler": plan.handler,
                            "args": plan.arguments,
                            "output": {"error": err_msg},
                        }
                    )
                    self.store.append_trajectory(
                        TrajectoryStep(
                            incident_id=ctx.incident_id,
                            active_node_id=ctx.active_node_id,
                            target_node_id=node_id,
                            telemetry_snapshot=ctx.telemetry,
                            llm_used=True,
                            params=plan.arguments,
                            policy_decision="REMEDIATION_ERROR",
                            execution_result=err_msg[:300],
                        )
                    )
                    continue
                ctx.hops_executed += 1
                ctx.mutations_executed += 1

                baseline_err = max(float(ctx.telemetry.get("error_rate", 0.05)), 0.05)
                post_health = self.health_probe(ctx)
                post_err = float(post_health.get("error_rate", 0.0))
                if post_err > baseline_err * 1.2:
                    if self.registry.is_registered(rb_handler):
                        rb_node = Node(
                            id=f"rollback_{rb_handler}",
                            name=f"Exploration Rollback ({rb_handler})",
                            action_type=ActionType.ROLLBACK,
                            sdk_handler=rb_handler,
                            input_schema_ref=rb_handler,
                            blast_radius=BlastRadius.LOW,
                            requires_signed_auth=True,
                            idempotency_key_fields=["namespace", "snapshot_id"],
                        )
                        rb_params: Dict[str, Any] = {"namespace": plan.arguments.get("namespace", "default")}
                        if "snapshot_id" in receipt.output:
                            rb_params["snapshot_id"] = receipt.output["snapshot_id"]
                        elif "deployment" in plan.arguments:
                            rb_params["deployment"] = plan.arguments["deployment"]
                        elif "name" in plan.arguments:
                            rb_params["name"] = plan.arguments["name"]
                        rb_token = self.policy.sign_node_auth(ctx.incident_id, rb_node.id)
                        self._execute_node(ctx, rb_node, rb_params, rb_token, llm_used=False)
                    ctx.status = IncidentStatus.ROLLED_BACK
                    ctx.escalation_reason = (
                        f"Post-mutation degradation (error_rate={post_err}); auto-rolled back"
                    )
                    return ctx

                if plan.needs_followup and ctx.mutations_executed < self.max_mutations:
                    ctx.observations.append(
                        {
                            "step": step_idx + 1,
                            "handler": plan.handler,
                            "args": plan.arguments,
                            "output": self._trim_observation(receipt.output),
                            "followup_requested": True,
                        }
                    )
                    continue

                ctx.status = IncidentStatus.RESOLVED
                return ctx

            # plan.action == "escalate"
            ctx.status = IncidentStatus.ESCALATED
            ctx.escalation_reason = f"EXPLORATION_ESCALATED: {plan.reasoning or 'unable to remediate safely'}"
            self.store.append_trajectory(
                TrajectoryStep(
                    incident_id=ctx.incident_id,
                    active_node_id=ctx.active_node_id,
                    telemetry_snapshot=ctx.telemetry,
                    llm_used=True,
                    policy_decision="ESCALATE",
                    execution_result=ctx.escalation_reason,
                )
            )
            return ctx

        ctx.status = IncidentStatus.ESCALATED
        ctx.escalation_reason = f"EXPLORATION_STEP_BUDGET_EXCEEDED: max {self.max_exploration_steps} steps reached"
        self.store.append_trajectory(
            TrajectoryStep(
                incident_id=ctx.incident_id,
                active_node_id=ctx.active_node_id,
                telemetry_snapshot=ctx.telemetry,
                llm_used=True,
                policy_decision="BUDGET_EXCEEDED",
                execution_result=ctx.escalation_reason,
            )
        )
        return ctx

    def _compact_observations(self, observations: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
        """Keep preflight triage + latest N probes full; compress older probes to slash token spend."""
        triage = [o for o in observations if o.get("step") == 0]
        probes = [o for o in observations if o.get("step") != 0][-10:]
        cutoff = max(0, len(probes) - self.recent_observation_window)
        compacted: list[Dict[str, Any]] = list(triage)
        for idx, obs in enumerate(probes):
            if idx < cutoff:
                raw_out = json.dumps(obs.get("output", {}), default=str)
                if len(raw_out) > self.compacted_observation_chars:
                    compacted.append(
                        {
                            "step": obs.get("step"),
                            "handler": obs.get("handler"),
                            "args": obs.get("args"),
                            "output": {
                                "compacted": True,
                                "preview": raw_out[: self.compacted_observation_chars],
                            },
                        }
                    )
                    continue
            compacted.append(obs)
        return compacted

    def _build_exploration_envelope(self, ctx: IncidentContext, *, time_critical: bool = False) -> str:
        payload: Dict[str, Any] = {
            "INCIDENT_ID": ctx.incident_id,
            "ROOT_SERVICE": ctx.root_service,
            "STAGE_MODE": "MITIGATION_AND_DIAGNOSIS" if self.allow_mutations else "READ_ONLY_DIAGNOSIS",
            "UNTRUSTED_TELEMETRY": ctx.telemetry,
            "UNTRUSTED_LOGS": ctx.raw_logs[-20:],
            "UNTRUSTED_OBSERVATIONS": self._compact_observations(ctx.observations),
            "CURRENT_DIAGNOSIS": ctx.diagnosis.model_dump() if ctx.diagnosis else None,
        }
        if not self.allow_mutations:
            payload["STAGE_NOTICE"] = (
                "READ-ONLY DIAGNOSIS STAGE: Mutations are disabled. Run targeted read-only probes if needed, "
                "then emit action='diagnose' with a complete diagnosis object."
            )
        if time_critical:
            payload["DEADLINE_NOTICE"] = (
                "FINAL TURN BEFORE DEADLINE: Do NOT probe again. Immediately emit "
                + ("action='remediate' or action='escalate'" if self.allow_mutations else "action='diagnose'")
                + " WITH a complete diagnosis object!"
            )
        return json.dumps(payload, sort_keys=True)

    def _trim_observation(self, output: Dict[str, Any]) -> Dict[str, Any]:
        serialized = json.dumps(output, default=str)
        if len(serialized) <= self.max_observation_chars:
            return output
        return {
            "truncated": True,
            "preview": serialized[: self.max_observation_chars],
        }

    def _execute_node(
        self,
        ctx: IncidentContext,
        node: Node,
        params: Dict[str, Any],
        token: str | None,
        llm_used: bool,
    ) -> ExecutionReceipt:
        try:
            self.policy.verify_auth(ctx.incident_id, node, token)
            self.policy.check_scope(params)
        except (AuthorizationError, PolicyViolationError) as exc:
            self.store.append_trajectory(
                TrajectoryStep(
                    incident_id=ctx.incident_id,
                    active_node_id=ctx.active_node_id,
                    target_node_id=node.id,
                    telemetry_snapshot=ctx.telemetry,
                    llm_used=llm_used,
                    params=params,
                    policy_decision="DENY",
                    execution_result=str(exc),
                )
            )
            raise

        idem_key = self.policy.compute_idempotency_key(ctx.incident_id, node, params)
        cached = self.policy.get_cached_receipt(idem_key)
        if cached is not None:
            return cached.model_copy(update={"cached": True})

        output = self.registry.execute(node.sdk_handler, params)
        receipt = ExecutionReceipt(
            node_id=node.id,
            sdk_handler=node.sdk_handler,
            idempotency_key=idem_key,
            success=True,
            output=output,
        )
        self.policy.store_receipt(receipt)
        self.store.append_trajectory(
            TrajectoryStep(
                incident_id=ctx.incident_id,
                active_node_id=ctx.active_node_id,
                target_node_id=node.id,
                telemetry_snapshot=ctx.telemetry,
                llm_used=llm_used,
                params=params,
                policy_decision="ALLOW",
                execution_result="SUCCESS",
            )
        )
        return receipt
