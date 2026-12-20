from __future__ import annotations
from pathlib import Path
from typing import Any, Dict, List
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from opspg.engine.correlator import AlertCorrelator
from opspg.engine.drift import handle_deploy_drift
from opspg.engine.runtime import OnlineInferenceRuntime
from opspg.evolution.approval import approve_mutation
from opspg.execution.policy import PolicyEngine
from opspg.execution.registry import AdapterRegistry
from opspg.ingestion.bootstrap import load_baseline_graph
from opspg.models.incident import Alert
from opspg.store.sqlite_store import SQLiteGraphStore

app = FastAPI(title="OpsPG SRE Remediation Platform", version="0.1.0")

store = SQLiteGraphStore(":memory:")
baseline = Path(__file__).resolve().parents[3] / "baselines" / "core_sre_graph.yaml"
if baseline.exists():
    load_baseline_graph(store, baseline)

policy = PolicyEngine(hmac_secret="dev-secret-key")
registry = AdapterRegistry()
runtime = OnlineInferenceRuntime(store=store, registry=registry, policy=policy)
correlator = AlertCorrelator()


class DeployWebhookPayload(BaseModel):
    service_name: str
    removed_components: List[str]
    version: str = "1.0.0"


class ApprovalRequest(BaseModel):
    approver_id: str


@app.post("/api/v1/alerts")
def ingest_alerts(alerts: List[Alert]) -> Dict[str, Any]:
    ctx = correlator.correlate(alerts)
    return {"incident_id": ctx.incident_id, "root_service": ctx.root_service, "active_node_id": ctx.active_node_id}


@app.post("/api/v1/webhooks/deploy")
def deploy_webhook(payload: DeployWebhookPayload) -> Dict[str, Any]:
    evicted = handle_deploy_drift(store, payload.removed_components)
    return {"service": payload.service_name, "evicted_nodes": evicted}


@app.post("/api/v1/evolution/approve/{proposal_id}")
def approve(proposal_id: str, req: ApprovalRequest) -> Dict[str, Any]:
    ok = approve_mutation(store, proposal_id, req.approver_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Proposal not found or not pending approval")
    return {"proposal_id": proposal_id, "status": "APPROVED", "approver_id": req.approver_id}


@app.get("/api/v1/audit/trajectories")
def list_trajectories() -> List[Dict[str, Any]]:
    return [t.model_dump(mode="json") for t in store.get_trajectories()]
