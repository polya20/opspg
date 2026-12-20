from __future__ import annotations
import json
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from opspg.models.incident import ExplorationAction


class ActionSelection(BaseModel):
    target_node_id: Optional[str] = None
    arguments: Dict[str, Any] = Field(default_factory=dict)
    reasoning: str = ""


class SolverClient(ABC):
    tokens_used: int = 0

    @abstractmethod
    def select_action(
        self,
        subgraph_context: str,
        telemetry: Dict[str, Any],
        raw_logs: List[str],
    ) -> ActionSelection: ...

    def plan_exploration(
        self,
        data_envelope: str,
        read_only_tools: List[Dict[str, Any]],
        remediation_tools: List[Dict[str, Any]],
        remaining_steps: int,
    ) -> ExplorationAction:
        return ExplorationAction(action="escalate", reasoning="Exploration not implemented by solver")


class StubSolverClient(SolverClient):
    """Deterministic offline solver for testing; isolates data in JSON envelope."""

    def __init__(
        self,
        forced_selection: ActionSelection | None = None,
        exploration_plan: List[ExplorationAction] | None = None,
    ):
        self.forced_selection = forced_selection
        self.exploration_plan = list(exploration_plan or [])
        self.call_count = 0
        self.exploration_calls = 0
        self.tokens_used = 0
        self.last_envelope: str | None = None

    def select_action(
        self,
        subgraph_context: str,
        telemetry: Dict[str, Any],
        raw_logs: List[str],
    ) -> ActionSelection:
        self.call_count += 1
        # Strict data/instruction separation: serialize telemetry & logs as JSON data envelope
        self.last_envelope = json.dumps(
            {"UNTRUSTED_TELEMETRY": telemetry, "UNTRUSTED_LOGS": raw_logs},
            sort_keys=True,
        )
        if self.forced_selection is not None:
            return self.forced_selection
        return ActionSelection(target_node_id=None, reasoning="No semantic match")

    def plan_exploration(
        self,
        data_envelope: str,
        read_only_tools: List[Dict[str, Any]],
        remediation_tools: List[Dict[str, Any]],
        remaining_steps: int,
    ) -> ExplorationAction:
        self.call_count += 1
        self.exploration_calls += 1
        self.last_envelope = data_envelope
        # Conservative deterministic token accounting for offline tests
        self.tokens_used += max(1, (len(data_envelope) + 3) // 4)
        if self.exploration_plan:
            return self.exploration_plan.pop(0)
        return ExplorationAction(action="escalate", reasoning="No exploration action planned")
