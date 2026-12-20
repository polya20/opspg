from __future__ import annotations
from typing import Any, Callable, Dict, Optional
from opspg.engine.expression import evaluate_condition
from opspg.engine.solver import SolverClient, StubSolverClient
from opspg.engine.subgraph import extract_2_hop_subgraph
from opspg.execution.policy import AuthorizationError, PolicyEngine, PolicyViolationError
from opspg.execution.registry import AdapterRegistry
from opspg.models.graph import ActionType, Edge, Node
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
        health_probe: Callable[[IncidentContext], Dict[str, float]] | None = None,
        max_mutations: int = 2,
        max_hops: int = 8,
    ):
        self.store = store
        self.registry = registry
        self.policy = policy
        self.solver = solver or StubSolverClient()
        self.health_probe = health_probe or (lambda ctx: {"error_rate": 0.01})
        self.max_mutations = max_mutations
        self.max_hops = max_hops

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

        # 3. Circuit breaker check before MUTATION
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

        if target_node.action_type == ActionType.MUTATION:
            ctx.mutations_executed += 1
            # 5. Post-mutation health probe & automatic rollback
            baseline_err = float(ctx.telemetry.get("error_rate", 0.05))
            post_health = self.health_probe(ctx)
            post_err = float(post_health.get("error_rate", 0.0))
            if post_err > baseline_err * 1.2:
                rb_node = self.store.get_node(target_node.rollback_node_id or "")
                if rb_node:
                    rb_token = self.policy.sign_node_auth(ctx.incident_id, rb_node.id)
                    self._execute_node(ctx, rb_node, chosen_params, rb_token, llm_used=False)
                ctx.status = IncidentStatus.ROLLED_BACK
                ctx.escalation_reason = f"Post-mutation degradation (error_rate={post_err}); auto-rolled back"
                return ctx
            ctx.status = IncidentStatus.RESOLVED

        return ctx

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
