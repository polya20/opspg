from __future__ import annotations
import json
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ActionSelection(BaseModel):
    target_node_id: Optional[str] = None
    arguments: Dict[str, Any] = Field(default_factory=dict)
    reasoning: str = ""


class SolverClient(ABC):
    @abstractmethod
    def select_action(
        self,
        subgraph_context: str,
        telemetry: Dict[str, Any],
        raw_logs: List[str],
    ) -> ActionSelection: ...


class StubSolverClient(SolverClient):
    """Deterministic offline solver for testing; isolates data in JSON envelope."""

    def __init__(self, forced_selection: ActionSelection | None = None):
        self.forced_selection = forced_selection
        self.call_count = 0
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
