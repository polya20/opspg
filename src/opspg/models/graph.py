from __future__ import annotations
from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel, Field, model_validator


class ActionType(str, Enum):
    DIAGNOSTIC = "DIAGNOSTIC"
    EVALUATION = "EVALUATION"
    MUTATION = "MUTATION"
    ROLLBACK = "ROLLBACK"
    ESCALATION = "ESCALATION"


class NodeStatus(str, Enum):
    PROPOSED = "PROPOSED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    ACTIVE = "ACTIVE"
    STALE = "STALE"
    DEPRECATED = "DEPRECATED"


class BlastRadius(str, Enum):
    READ_ONLY = "READ_ONLY"
    LOW = "LOW"
    HIGH = "HIGH"


class EdgeAttributes(BaseModel):
    condition_expr: Optional[str] = Field(
        default=None, description="Safe deterministic boolean expression"
    )
    semantic_condition: Optional[str] = Field(
        default=None, description="Natural language condition for LLM evaluation"
    )
    guidance: str = Field(..., description="Execution guidance")
    pitfalls: str = Field(default="None", description="Anti-patterns to avoid")


class Edge(BaseModel):
    source_node_id: str
    target_node_id: str
    relationship: str = "transitions_to"
    priority: int = 0
    attributes: EdgeAttributes


class Node(BaseModel):
    id: str
    name: str
    action_type: ActionType
    status: NodeStatus = NodeStatus.ACTIVE
    sdk_handler: str
    input_schema_ref: str
    blast_radius: BlastRadius = BlastRadius.READ_ONLY
    rollback_node_id: Optional[str] = None
    requires_signed_auth: bool = False
    service_dependencies: List[str] = Field(default_factory=list)
    idempotency_key_fields: List[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_mutation_requirements(self) -> "Node":
        if self.action_type == ActionType.MUTATION:
            if not self.rollback_node_id:
                raise ValueError(f"MUTATION node '{self.id}' must define rollback_node_id")
            if not self.requires_signed_auth:
                raise ValueError(f"MUTATION node '{self.id}' must set requires_signed_auth=True")
        return self


class ProceduralGraph(BaseModel):
    version: int = 1
    nodes: Dict[str, Node] = Field(default_factory=dict)
    edges: List[Edge] = Field(default_factory=list)
