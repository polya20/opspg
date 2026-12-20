from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    RESOLVED = "RESOLVED"
    EXPLORATION = "EXPLORATION"
    ESCALATED = "ESCALATED"
    ROLLED_BACK = "ROLLED_BACK"


class DiagnosisReport(BaseModel):
    root_cause: str = Field(..., min_length=1)
    faulty_component: str = Field(..., min_length=1)
    fault_category: str = Field(default="unknown")
    evidence: List[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)


class ExplorationAction(BaseModel):
    action: Literal["probe", "diagnose", "remediate", "escalate"]
    handler: Optional[str] = None
    arguments: Dict[str, Any] = Field(default_factory=dict)
    rollback_handler: Optional[str] = None
    needs_followup: bool = False
    diagnosis: Optional[DiagnosisReport] = None
    reasoning: str = ""


class Alert(BaseModel):
    alert_id: str
    service: str
    alert_type: str
    severity: str = "critical"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    trace_id: Optional[str] = None
    telemetry: Dict[str, Any] = Field(default_factory=dict)
    raw_log: Optional[str] = None


class IncidentContext(BaseModel):
    incident_id: str
    root_service: str
    active_node_id: str
    alerts: List[Alert] = Field(default_factory=list)
    telemetry: Dict[str, Any] = Field(default_factory=dict)
    raw_logs: List[str] = Field(default_factory=list)
    status: IncidentStatus = IncidentStatus.OPEN
    mutations_executed: int = 0
    hops_executed: int = 0
    llm_calls: int = 0
    tokens_used: int = 0
    diagnosis: Optional[DiagnosisReport] = None
    observations: List[Dict[str, Any]] = Field(default_factory=list)
    escalation_reason: Optional[str] = None


class ExecutionReceipt(BaseModel):
    node_id: str
    sdk_handler: str
    idempotency_key: str
    success: bool
    output: Dict[str, Any] = Field(default_factory=dict)
    cached: bool = False
    error: Optional[str] = None


class TrajectoryStep(BaseModel):
    incident_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    active_node_id: str
    target_node_id: Optional[str] = None
    telemetry_snapshot: Dict[str, Any] = Field(default_factory=dict)
    llm_used: bool = False
    params: Dict[str, Any] = Field(default_factory=dict)
    policy_decision: str = "ALLOW"
    execution_result: Optional[str] = None
    post_health_status: Optional[str] = None
