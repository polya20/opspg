from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from opspg.sregym.runner import SREGymIncidentResult, SREGymSuiteReport
from opspg.store.base import GraphStore


class SREGymConductorBridge:
    """Exports SREGym-compatible trajectory artifacts and leaderboard summary tables."""

    def __init__(self, agent_name: str = "OpsPG-v0.3", model_name: str = "gpt-4.1") -> None:
        self.agent_name = agent_name
        self.model_name = model_name

    def build_submission_payload(
        self,
        report: SREGymSuiteReport,
        store: GraphStore,
        suite_name: str = "SREGym-Lite",
    ) -> Dict[str, Any]:
        trajectories: Dict[str, List[Dict[str, Any]]] = {}
        for r in report.results:
            inc_id = f"sregym-{r.problem_id}"
            trajectories[r.problem_id] = [
                step.model_dump(mode="json") for step in store.get_trajectories(inc_id)
            ]

        return {
            "schema_version": "1.0",
            "submitted_at": datetime.now(timezone.utc).isoformat(),
            "agent": self.agent_name,
            "model": self.model_name,
            "suite": suite_name,
            "summary": {
                "total_problems": report.total_problems,
                "diag_rate_pct": report.diag_rate_pct,
                "mit_rate_pct": report.mit_rate_pct,
                "e2e_rate_pct": report.e2e_rate_pct,
                "mean_ttd_seconds": report.mean_ttd_seconds,
                "mean_ttm_seconds": report.mean_ttm_seconds,
                "mean_tokens": report.mean_tokens,
            },
            "results": [r.model_dump(mode="json") for r in report.results],
            "trajectories": trajectories,
        }

    def write_submission_artifact(
        self,
        output_path: Path,
        report: SREGymSuiteReport,
        store: GraphStore,
        suite_name: str = "SREGym-Lite",
    ) -> Path:
        payload = self.build_submission_payload(report, store, suite_name=suite_name)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return output_path

    def format_leaderboard_markdown(self, report: SREGymSuiteReport, suite_name: str = "SREGym-Lite") -> str:
        lines = [
            f"### {self.agent_name} ({self.model_name}) — {suite_name} Benchmark Summary",
            "",
            "| Agent | Model | Diag. (%) | Mit. (%) | E2E (%) | TTD (s) | TTM (s) | Mean Tokens |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            f"| {self.agent_name} | {self.model_name} | {report.diag_rate_pct:.1f} | {report.mit_rate_pct:.1f} | **{report.e2e_rate_pct:.1f}** | {report.mean_ttd_seconds:.1f} | {report.mean_ttm_seconds:.1f} | {report.mean_tokens:,.0f} |",
        ]
        return "\n".join(lines)
