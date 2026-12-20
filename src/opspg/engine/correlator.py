from __future__ import annotations
import uuid
from typing import Dict, List
from opspg.models.incident import Alert, IncidentContext


class AlertCorrelator:
    """Deduplicates alert storms and anchors on the upstream root-cause service."""

    def __init__(
        self,
        upstream_map: Dict[str, str] | None = None,
        service_to_entry_node: Dict[str, str] | None = None,
    ):
        # downstream_service -> upstream_service
        self.upstream_map = upstream_map or {"api-gateway": "orders-db"}
        self.service_to_entry_node = service_to_entry_node or {
            "orders-db": "proc_detect_db_spike",
            "api-gateway": "proc_throttle_ingress",
        }

    def correlate(self, alerts: List[Alert]) -> IncidentContext:
        if not alerts:
            raise ValueError("Cannot correlate empty alert list")

        services_present = {a.service for a in alerts}
        # Score services: upstream dependencies get highest weight
        root_service = alerts[0].service
        for svc in services_present:
            upstream = self.upstream_map.get(svc)
            if upstream and upstream in services_present:
                root_service = upstream
                break

        merged_telemetry: Dict[str, object] = {}
        raw_logs: List[str] = []
        for a in alerts:
            merged_telemetry.update(a.telemetry)
            if a.raw_log:
                raw_logs.append(a.raw_log)

        entry_node = self.service_to_entry_node.get(root_service, "proc_detect_db_spike")
        return IncidentContext(
            incident_id=f"inc-{uuid.uuid4().hex[:8]}",
            root_service=root_service,
            active_node_id=entry_node,
            alerts=alerts,
            telemetry=merged_telemetry,
            raw_logs=raw_logs,
        )
