from __future__ import annotations
from typing import Any, Dict, List
from opspg.engine.expression import evaluate_condition
from opspg.models.evolution import GraphMutationProposal, MutationType, SandboxResult
from opspg.store.base import GraphStore


class RegressionCase:
    def __init__(
        self,
        name: str,
        source_node_id: str,
        telemetry: Dict[str, Any],
        expected_target_id: str | None,
    ):
        self.name = name
        self.source_node_id = source_node_id
        self.telemetry = telemetry
        self.expected_target_id = expected_target_id


class ReplaySandbox:
    """Tier 1 Deterministic Trajectory Replay Sandbox."""

    def __init__(self, store: GraphStore):
        self.store = store
        self.run_count = 0

    def validate(
        self, proposal: GraphMutationProposal, regression_corpus: List[RegressionCase]
    ) -> SandboxResult:
        self.run_count += 1
        # Build a virtual edge view with the proposed mutation applied
        edges = list(self.store.get_graph().edges)
        simulated_edges = []
        for e in edges:
            if (
                proposal.mutation_type == MutationType.UPDATE_CONDITION
                and e.source_node_id == proposal.source_node_id
                and e.target_node_id == proposal.target_node_id
            ):
                new_attrs = e.attributes.model_copy(
                    update={"condition_expr": proposal.payload["condition_expr"]}
                )
                simulated_edges.append(e.model_copy(update={"attributes": new_attrs}))
            else:
                simulated_edges.append(e)

        for case in regression_corpus:
            outgoing = [e for e in simulated_edges if e.source_node_id == case.source_node_id]
            matched = [
                e.target_node_id
                for e in outgoing
                if evaluate_condition(e.attributes.condition_expr, case.telemetry)
            ]
            actual = matched[0] if matched else None
            if actual != case.expected_target_id:
                return SandboxResult(
                    passed=False,
                    failed_case=case.name,
                    details=f"Expected {case.expected_target_id}, got {actual}",
                )

        return SandboxResult(passed=True, details="All regression cases passed")
