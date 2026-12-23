from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from pydantic import BaseModel

from opspg.engine.runtime import OnlineInferenceRuntime
from opspg.engine.solver import StubSolverClient
from opspg.execution.policy import PolicyEngine
from opspg.execution.registry import AdapterRegistry
from opspg.ingestion.bootstrap import load_baseline_graph
from opspg.models.incident import DiagnosisReport, IncidentContext
from opspg.store.sqlite_store import SQLiteGraphStore

RCAEVAL_BASELINE = Path(__file__).resolve().parents[3] / "baselines" / "rcaeval_rca_graph.yaml"

_INFRA_PREFIXES = ("node-", "main", "loadgenerator", "istio-ingress", "istio-egress", "kube-")
_RESOURCE_TOKENS = ("cpu", "mem", "memory", "disk", "fs-", "diskio", "socket", "swap")
_LATENCY_TOKENS = ("latency",)
_ERROR_TOKENS = ("error", "errs", "drop", "dropped", "fail")
_COUNTER_SUFFIXES = ("-total", "-seconds", "_total")


class ProfileTelemetryInput(BaseModel):
    case_id: str


class RankRootCauseInput(BaseModel):
    case_id: str


def _classify_metric(col: str) -> str:
    lower = col.lower()
    suffix = lower.split("_", 1)[1] if "_" in lower else lower
    if any(tok in suffix for tok in _ERROR_TOKENS):
        return "error"
    if any(tok in suffix for tok in _LATENCY_TOKENS):
        return "latency"
    if any(tok in suffix for tok in _RESOURCE_TOKENS):
        return "resource"
    return "traffic"


def _is_counter_column(col: str, values: np.ndarray) -> bool:
    lower = col.lower()
    if any(lower.endswith(sfx) for sfx in _COUNTER_SUFFIXES):
        return True
    # Also detect strictly non-decreasing monotonic counters with large range
    if len(values) >= 20:
        diffs = np.diff(values)
        valid = diffs[~np.isnan(diffs)]
        if len(valid) >= 15 and np.mean(valid >= -1e-9) > 0.98 and (np.nanmax(values) - np.nanmin(values)) > 0:
            if np.nanmin(values) >= 0 and np.nanpercentile(valid, 90) > 0:
                return True
    return False


def _service_from_col(col: str) -> str:
    return col.split("_", 1)[0]


def _is_infra_col(col: str) -> bool:
    lower = col.lower()
    if lower in {"time", "timestamp"}:
        return True
    svc = _service_from_col(lower)
    return any(svc.startswith(p) or svc == p.rstrip("-") for p in _INFRA_PREFIXES)


def _robust_anomaly_profile(
    normal_vals: np.ndarray,
    anomal_vals: np.ndarray,
    *,
    two_sided: bool = False,
) -> Dict[str, float]:
    """Compute scale-invariant robust anomaly peak, sustained shift, and onset index."""
    a = normal_vals[np.isfinite(normal_vals)]
    b = anomal_vals[np.isfinite(anomal_vals)]
    if len(a) < 5 or len(b) < 3:
        return {"peak_z": 0.0, "sustained_z": 0.0, "max_z": 0.0, "onset_frac": 1.0, "active_frac": 0.0}

    # Trim extreme baseline warmup outliers using trailing steady-state baseline
    if len(a) > 60:
        a_ref = a[-min(len(a), 300):]
    else:
        a_ref = a

    med = float(np.median(a_ref))
    q75, q25 = np.percentile(a_ref, [75, 25])
    iqr_scale = float(q75 - q25) / 1.349
    mad_scale = float(np.median(np.abs(a_ref - med))) * 1.4826
    std_scale = float(np.std(a_ref))

    # Avoid IQR==0 raw-unit explosion while keeping high sensitivity for zero-baseline errors/drops
    rel_floor = max(abs(med) * 0.03, 1e-6)
    scale = max(iqr_scale, mad_scale, std_scale * 0.65, rel_floor)

    raw_z = (b - med) / scale
    if two_sided:
        z = np.abs(raw_z)
    else:
        z = np.maximum(raw_z, 0.0)

    # Focus on the post-injection window (first 180 samples if long)
    w = z[: min(len(z), 180)]
    max_z = float(np.max(w))
    p95 = float(np.percentile(w, 95))
    p80 = float(np.percentile(w, 80))
    med_z = float(np.median(w))
    sustained_z = 0.45 * p95 + 0.35 * p80 + 0.20 * med_z

    # Dampen runaway z-scores smoothly via log compression above 20 sigma so 1e5 byte spikes don't crush 30 sigma CPU spikes
    def _compress(val: float) -> float:
        if val <= 20.0:
            return val
        return 20.0 + 6.0 * math.log1p((val - 20.0) / 6.0)

    above = np.where(w >= 3.5)[0]
    onset_frac = float(above[0]) / max(1.0, float(len(w))) if len(above) > 0 else 1.0
    active_frac = float(np.mean(w >= 3.0))

    return {
        "peak_z": _compress(p95),
        "sustained_z": _compress(sustained_z),
        "max_z": _compress(max_z),
        "onset_frac": onset_frac,
        "active_frac": active_frac,
    }


def _profile_dataframe(
    df: pd.DataFrame,
    inject_time: float,
    *,
    kind_override: Optional[str] = None,
    service_parser: Optional[Any] = None,
) -> Dict[str, Dict[str, Any]]:
    if df is None or df.empty or "time" not in df.columns:
        return {}
    normal_df = df[df["time"] < inject_time]
    anomal_df = df[df["time"] >= inject_time]
    if len(normal_df) < 5 or len(anomal_df) < 3:
        return {}

    profiles: Dict[str, Dict[str, Any]] = {}
    for col in df.columns:
        if col == "time" or _is_infra_col(col):
            continue
        if not pd.api.types.is_numeric_dtype(df[col]):
            continue
        full_vals = df[col].to_numpy(dtype=float, copy=False)
        if np.all(~np.isfinite(full_vals)):
            continue
        norm_vals = normal_df[col].to_numpy(dtype=float, copy=False)
        anom_vals = anomal_df[col].to_numpy(dtype=float, copy=False)

        # Convert cumulative Prometheus counters into per-step rates before anomaly scoring
        if _is_counter_column(col, full_vals):
            norm_vals = np.maximum(np.diff(norm_vals), 0.0)
            anom_vals = np.maximum(np.diff(anom_vals), 0.0)

        if np.nanstd(norm_vals) == 0.0 and np.nanstd(anom_vals) == 0.0 and np.nanmedian(norm_vals) == np.nanmedian(anom_vals):
            continue

        mtype = kind_override or _classify_metric(col)
        two_sided = mtype == "traffic"
        prof = _robust_anomaly_profile(norm_vals, anom_vals, two_sided=two_sided)
        svc = service_parser(col) if service_parser else _service_from_col(col)
        profiles[col] = {
            "column": col,
            "service": svc,
            "kind": mtype,
            **prof,
        }
    return profiles


def _normalize_trace_service(col: str) -> str:
    svc = col.split("_", 1)[0]
    if svc == "frontendservice":
        return "frontend"
    return svc


class RCAEvalProceduralAdapter:
    """Typed zero-LLM OpsPG adapter for RCAEval procedural graph execution."""

    def __init__(self) -> None:
        self._cases: Dict[str, Dict[str, Any]] = {}
        self._state: Dict[str, Dict[str, Any]] = {}

    def load_case(
        self,
        case_id: str,
        metrics_df: pd.DataFrame,
        inject_time: float,
        *,
        tracets_lat_df: Optional[pd.DataFrame] = None,
        tracets_err_df: Optional[pd.DataFrame] = None,
        logts_df: Optional[pd.DataFrame] = None,
    ) -> None:
        self._cases[case_id] = {
            "metrics_df": metrics_df,
            "inject_time": inject_time,
            "tracets_lat_df": tracets_lat_df,
            "tracets_err_df": tracets_err_df,
            "logts_df": logts_df,
        }

    def profile_telemetry(self, args: ProfileTelemetryInput) -> Dict[str, Any]:
        c = self._cases[args.case_id]
        inject_time = float(c["inject_time"])
        metric_profiles = _profile_dataframe(c["metrics_df"], inject_time)

        trace_lat_profiles = _profile_dataframe(
            c["tracets_lat_df"], inject_time, kind_override="trace_lat", service_parser=_normalize_trace_service
        ) if c.get("tracets_lat_df") is not None else {}
        trace_err_profiles = _profile_dataframe(
            c["tracets_err_df"], inject_time, kind_override="trace_err", service_parser=_normalize_trace_service
        ) if c.get("tracets_err_df") is not None else {}
        log_profiles = _profile_dataframe(
            c["logts_df"], inject_time, kind_override="log", service_parser=_normalize_trace_service
        ) if c.get("logts_df") is not None else {}

        res_scores = [p["sustained_z"] for p in metric_profiles.values() if p["kind"] == "resource"]
        lat_scores = [p["sustained_z"] for p in metric_profiles.values() if p["kind"] in ("latency", "error")]
        max_res = max(res_scores, default=0.0)
        max_lat = max(lat_scores, default=0.0)

        has_multisource = bool(trace_lat_profiles or trace_err_profiles or log_profiles)
        has_strong_res = max_res >= 5.5 and max_res >= 0.72 * max_lat

        self._state[args.case_id] = {
            "metric_profiles": metric_profiles,
            "trace_lat_profiles": trace_lat_profiles,
            "trace_err_profiles": trace_err_profiles,
            "log_profiles": log_profiles,
            "max_resource_score": max_res,
            "max_latency_score": max_lat,
        }
        return {
            "has_multisource_telemetry": has_multisource,
            "has_strong_resource_saturation": has_strong_res,
            "max_resource_score": round(max_res, 3),
            "max_latency_score": round(max_lat, 3),
            "profiled_metrics": len(metric_profiles),
        }

    def _aggregate_service_scores(
        self,
        case_id: str,
        *,
        resource_weight: float,
        latency_weight: float,
        error_weight: float,
        traffic_weight: float,
        onset_bonus: float,
        include_multisource: bool = False,
    ) -> Dict[str, Any]:
        st = self._state[case_id]
        by_svc: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}

        for p in st["metric_profiles"].values():
            by_svc.setdefault(p["service"], {}).setdefault(p["kind"], []).append(p)

        if include_multisource:
            for key in ("trace_lat_profiles", "trace_err_profiles", "log_profiles"):
                for p in st[key].values():
                    by_svc.setdefault(p["service"], {}).setdefault(p["kind"], []).append(p)

        def _best(items: List[Dict[str, Any]]) -> Tuple[float, float, float]:
            if not items:
                return 0.0, 1.0, 0.0
            scored = sorted(
                items,
                key=lambda x: (0.65 * x["sustained_z"] + 0.35 * x["peak_z"]) * (1.0 + 0.25 * x["active_frac"]),
                reverse=True,
            )
            top = scored[0]
            base = (0.65 * top["sustained_z"] + 0.35 * top["peak_z"]) * (1.0 + 0.20 * top["active_frac"])
            # Secondary corroborating metric in same family adds gentle boost
            if len(scored) > 1 and scored[1]["sustained_z"] >= 3.5:
                base += 0.15 * scored[1]["sustained_z"]
            return base, top["onset_frac"], top["active_frac"]

        ranked_services: List[Tuple[str, float, str]] = []
        col_ranks: List[Tuple[str, float]] = []

        for svc, kinds in by_svc.items():
            r_score, r_onset, _ = _best(kinds.get("resource", []))
            l_score, l_onset, _ = _best(kinds.get("latency", []))
            e_score, e_onset, _ = _best(kinds.get("error", []))
            t_score, t_onset, _ = _best(kinds.get("traffic", []))

            # Primary dominant metric signal + corroborating cross-family consensus
            metric_components = [
                ("resource", resource_weight * r_score, r_onset),
                ("latency", latency_weight * l_score, l_onset),
                ("error", error_weight * e_score, e_onset),
                ("traffic", traffic_weight * t_score, t_onset),
            ]
            metric_components.sort(key=lambda x: x[1], reverse=True)
            primary_name, primary_val, primary_onset = metric_components[0]
            secondary_val = sum(v for _, v, _ in metric_components[1:3]) * 0.22

            # Multi-source traces & logs act as corroborating evidence (never overriding direct physical resource saturation)
            ms_boost = 0.0
            if include_multisource:
                tl_score, _, _ = _best(kinds.get("trace_lat", []))
                te_score, _, _ = _best(kinds.get("trace_err", []))
                lg_score, _, _ = _best(kinds.get("log", []))
                if primary_val >= 3.0:
                    ms_boost = 0.22 * te_score + 0.14 * tl_score + 0.10 * lg_score
                else:
                    # Fallback when no metric exists for a service (e.g., code-only fault with error logs/spans)
                    ms_boost = 0.55 * te_score + 0.35 * tl_score + 0.25 * lg_score

            # Earlier anomaly onset gets rewarded (root cause fires before propagated callers)
            early_factor = 1.0 + onset_bonus * max(0.0, 1.0 - primary_onset)
            total = (primary_val + secondary_val + ms_boost) * early_factor

            # Mild gateway fan-in damping ONLY when pure latency/traffic without direct resource saturation
            if svc in {"frontend", "front-end", "ts-ui-dashboard"} and r_score < 4.5 and l_score > 0:
                total *= 0.86

            ranked_services.append((svc, total, primary_name))

        ranked_services.sort(key=lambda x: x[1], reverse=True)

        # Also produce fine-grained column ranking ordered by service priority + within-service score
        for svc, svc_score, _ in ranked_services:
            svc_cols = [p for p in st["metric_profiles"].values() if p["service"] == svc]
            svc_cols.sort(key=lambda x: 0.65 * x["sustained_z"] + 0.35 * x["peak_z"], reverse=True)
            for idx, cprof in enumerate(svc_cols):
                col_ranks.append((cprof["column"], svc_score - idx * 1e-3))

        return {
            "service_ranks": [s for s, _, _ in ranked_services],
            "column_ranks": [c for c, _ in col_ranks],
            "top_service": ranked_services[0][0] if ranked_services else "unknown",
            "top_signal": ranked_services[0][2] if ranked_services else "none",
            "scores": {s: round(sc, 3) for s, sc, _ in ranked_services[:10]},
        }

    def rank_resource_origin(self, args: RankRootCauseInput) -> Dict[str, Any]:
        return self._aggregate_service_scores(
            args.case_id,
            resource_weight=1.35,
            latency_weight=0.72,
            error_weight=0.80,
            traffic_weight=0.55,
            onset_bonus=0.22,
            include_multisource=False,
        )

    def rank_network_cascade(self, args: RankRootCauseInput) -> Dict[str, Any]:
        return self._aggregate_service_scores(
            args.case_id,
            resource_weight=0.95,
            latency_weight=1.25,
            error_weight=1.20,
            traffic_weight=0.85,
            onset_bonus=0.35,
            include_multisource=False,
        )

    def fuse_multisource(self, args: RankRootCauseInput) -> Dict[str, Any]:
        st = self._state[args.case_id]
        has_strong_res = st["max_resource_score"] >= 5.5 and st["max_resource_score"] >= 0.72 * st["max_latency_score"]
        return self._aggregate_service_scores(
            args.case_id,
            resource_weight=1.35 if has_strong_res else 1.05,
            latency_weight=0.82 if has_strong_res else 1.15,
            error_weight=0.95,
            traffic_weight=0.60,
            onset_bonus=0.28,
            include_multisource=True,
        )


class OpsPGRCAEvalRunner:
    """Executes RCAEval failure cases through OpsPG's OnlineInferenceRuntime + rcaeval_rca_graph.yaml (0 LLM calls)."""

    def __init__(self, graph_path: Path = RCAEVAL_BASELINE) -> None:
        self.store = SQLiteGraphStore(":memory:")
        load_baseline_graph(self.store, graph_path)
        self.adapter = RCAEvalProceduralAdapter()
        self.registry = AdapterRegistry(live_only=True)
        self.registry.register(
            "rca.profile_telemetry",
            ProfileTelemetryInput,
            self.adapter.profile_telemetry,
            read_only=True,
            description="Profile metric, trace, and log anomaly onset and sustained shifts",
        )
        self.registry.register(
            "rca.fuse_multisource",
            RankRootCauseInput,
            self.adapter.fuse_multisource,
            read_only=True,
            description="Fuse metrics, traces, and logs to localize root-cause service",
        )
        self.registry.register(
            "rca.rank_resource_origin",
            RankRootCauseInput,
            self.adapter.rank_resource_origin,
            read_only=True,
            description="Localize resource saturation root-cause service",
        )
        self.registry.register(
            "rca.rank_network_cascade",
            RankRootCauseInput,
            self.adapter.rank_network_cascade,
            read_only=True,
            description="Localize network delay/loss root-cause service",
        )
        self.policy = PolicyEngine(hmac_secret="opspg-rcaeval-secret")
        self.runtime = OnlineInferenceRuntime(
            store=self.store,
            registry=self.registry,
            policy=self.policy,
            solver=StubSolverClient(),
            enable_exploration=False,
            allow_mutations=False,
        )

    def localize(
        self,
        case_id: str,
        metrics_df: pd.DataFrame,
        inject_time: float,
        *,
        tracets_lat_df: Optional[pd.DataFrame] = None,
        tracets_err_df: Optional[pd.DataFrame] = None,
        logts_df: Optional[pd.DataFrame] = None,
    ) -> Dict[str, Any]:
        self.adapter.load_case(
            case_id,
            metrics_df,
            inject_time,
            tracets_lat_df=tracets_lat_df,
            tracets_err_df=tracets_err_df,
            logts_df=logts_df,
        )
        # Step 1: deterministic entry telemetry profiling
        profile_summary = self.registry.execute("rca.profile_telemetry", {"case_id": case_id})

        # Step 2: traverse OpsPG Procedural Graph via OnlineInferenceRuntime (0 LLM calls!)
        ctx = IncidentContext(
            incident_id=f"rca-{case_id}",
            root_service="microservice-mesh",
            active_node_id="rca_triage_entry",
            telemetry=profile_summary,
        )
        final_ctx = self.runtime.step(ctx, action_params={"case_id": case_id})
        ranking_output = final_ctx.observations[-1]["output"] if final_ctx.observations else {}

        top_svc = ranking_output.get("top_service", "unknown")
        branch_node = final_ctx.active_node_id
        diag = DiagnosisReport(
            root_cause=f"Localized root cause to service '{top_svc}' via procedural graph node '{branch_node}'",
            faulty_component=top_svc,
            fault_category=ranking_output.get("top_signal", "telemetry_anomaly"),
            evidence=[f"branch={branch_node}", f"scores={ranking_output.get('scores', {})}"],
            confidence=0.92,
        )
        return {
            "ranks": ranking_output.get("column_ranks") or ranking_output.get("service_ranks", []),
            "service_ranks": ranking_output.get("service_ranks", []),
            "branch_node": branch_node,
            "llm_calls": final_ctx.llm_calls,
            "tokens_used": final_ctx.tokens_used,
            "diagnosis": diag.model_dump(),
        }
