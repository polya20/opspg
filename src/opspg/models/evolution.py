from __future__ import annotations
import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class MutationType(str, Enum):
    ADD_NODE = "ADD_NODE"
    ADD_EDGE = "ADD_EDGE"
    UPDATE_CONDITION = "UPDATE_CONDITION"
    ADD_PITFALL = "ADD_PITFALL"


class ProposalStatus(str, Enum):
    PROPOSED = "PROPOSED"
    REJECTED = "REJECTED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"


class GraphMutationProposal(BaseModel):
    proposal_id: str
    mutation_type: MutationType
    source_node_id: str
    target_node_id: str
    payload: Dict[str, Any]
    status: ProposalStatus = ProposalStatus.PROPOSED
    approver_id: Optional[str] = None

    def signature(self) -> str:
        raw = json.dumps(
            {
                "type": self.mutation_type.value,
                "source": self.source_node_id,
                "target": self.target_node_id,
                "payload": self.payload,
            },
            sort_keys=True,
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class RejectionRecord(BaseModel):
    signature: str
    proposal_id: str
    reason: str
    rejected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SandboxResult(BaseModel):
    passed: bool
    failed_case: Optional[str] = None
    details: str = ""
