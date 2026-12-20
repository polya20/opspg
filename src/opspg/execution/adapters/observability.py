from __future__ import annotations

from typing import Any, Dict, List, Optional
import httpx
from pydantic import BaseModel, Field


class PromQueryInput(BaseModel):
    query: str = Field(..., min_length=1, max_length=512)
    time: Optional[str] = Field(default=None)


class PromQueryRangeInput(BaseModel):
    query: str = Field(..., min_length=1, max_length=512)
    start: str = Field(..., min_length=1)
    end: str = Field(..., min_length=1)
    step: str = Field(default="60s", pattern=r"^[0-9]+(s|m|h)$")


class JaegerServicesInput(BaseModel):
    pass


class JaegerTracesInput(BaseModel):
    service: str = Field(..., min_length=1, max_length=128)
    limit: int = Field(default=10, ge=1, le=50)
    lookback: str = Field(default="15m", pattern=r"^[0-9]+(m|h)$")
    min_duration: Optional[str] = Field(default=None, pattern=r"^[0-9]+(ms|s)$")
    only_errors: bool = Field(default=False)


class LokiQueryInput(BaseModel):
    logql: str = Field(..., min_length=1, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)
    since_minutes: int = Field(default=15, ge=1, le=240)


class ObservabilityAdapter:
    """Typed read-only Prometheus, Jaeger, and Loki client with bounded response trimming."""

    def __init__(
        self,
        prometheus_url: str = "http://localhost:9090",
        jaeger_url: str = "http://localhost:16686",
        loki_url: str = "http://localhost:3100",
        http_client: Optional[httpx.Client] = None,
        max_series: int = 20,
        max_log_lines: int = 50,
    ) -> None:
        self.prometheus_url = prometheus_url.rstrip("/")
        self.jaeger_url = jaeger_url.rstrip("/")
        self.loki_url = loki_url.rstrip("/")
        self._client = http_client or httpx.Client(timeout=10.0)
        self.max_series = max_series
        self.max_log_lines = max_log_lines
        self.calls: List[tuple[str, Dict[str, Any]]] = []

    def prom_query(self, args: PromQueryInput) -> Dict[str, Any]:
        self.calls.append(("obs.prom_query", args.model_dump()))
        params: Dict[str, Any] = {"query": args.query}
        if args.time:
            params["time"] = args.time
        resp = self._client.get(f"{self.prometheus_url}/api/v1/query", params=params)
        resp.raise_for_status()
        payload = resp.json()
        results = payload.get("data", {}).get("result", [])
        return {
            "status": payload.get("status", "unknown"),
            "result_count": len(results),
            "truncated": len(results) > self.max_series,
            "result": results[: self.max_series],
        }

    def prom_query_range(self, args: PromQueryRangeInput) -> Dict[str, Any]:
        self.calls.append(("obs.prom_query_range", args.model_dump()))
        params = {
            "query": args.query,
            "start": args.start,
            "end": args.end,
            "step": args.step,
        }
        resp = self._client.get(f"{self.prometheus_url}/api/v1/query_range", params=params)
        resp.raise_for_status()
        payload = resp.json()
        results = payload.get("data", {}).get("result", [])
        trimmed = []
        for series in results[: self.max_series]:
            vals = series.get("values", [])
            trimmed.append({"metric": series.get("metric", {}), "values": vals[-15:]})
        return {
            "status": payload.get("status", "unknown"),
            "result_count": len(results),
            "truncated": len(results) > self.max_series,
            "result": trimmed,
        }

    def jaeger_services(self, args: JaegerServicesInput) -> Dict[str, Any]:
        self.calls.append(("obs.jaeger_services", args.model_dump()))
        resp = self._client.get(f"{self.jaeger_url}/api/services")
        resp.raise_for_status()
        services = resp.json().get("data", [])
        return {"count": len(services), "services": services[:50]}

    def jaeger_traces(self, args: JaegerTracesInput) -> Dict[str, Any]:
        self.calls.append(("obs.jaeger_traces", args.model_dump()))
        params: Dict[str, Any] = {
            "service": args.service,
            "limit": args.limit,
            "lookback": args.lookback,
        }
        if args.min_duration:
            params["minDuration"] = args.min_duration
        if args.only_errors:
            params["tags"] = '{"error":"true"}'
        resp = self._client.get(f"{self.jaeger_url}/api/traces", params=params)
        resp.raise_for_status()
        raw_traces = resp.json().get("data", [])
        summarized = []
        for tr in raw_traces[: args.limit]:
            spans = tr.get("spans", [])
            error_spans = [
                {
                    "operation": sp.get("operationName"),
                    "duration_us": sp.get("duration"),
                    "tags": {t["key"]: t["value"] for t in sp.get("tags", []) if t.get("key") in {"error", "http.status_code", "otel.status_code", "otel.status_description"}},
                }
                for sp in spans
                if any(
                    (t.get("key") == "error" and str(t.get("value")).lower() == "true")
                    or (t.get("key") == "otel.status_code" and str(t.get("value")).upper() == "ERROR")
                    for t in sp.get("tags", [])
                )
            ]
            summarized.append(
                {
                    "trace_id": tr.get("traceID"),
                    "span_count": len(spans),
                    "error_spans": error_spans[:10],
                }
            )
        return {"service": args.service, "trace_count": len(summarized), "traces": summarized}

    def loki_query(self, args: LokiQueryInput) -> Dict[str, Any]:
        self.calls.append(("obs.loki_query", args.model_dump()))
        params = {
            "query": args.logql,
            "limit": min(args.limit, self.max_log_lines),
        }
        resp = self._client.get(f"{self.loki_url}/loki/api/v1/query_range", params=params)
        resp.raise_for_status()
        streams = resp.json().get("data", {}).get("result", [])
        lines: List[Dict[str, Any]] = []
        for stream in streams:
            labels = stream.get("stream", {})
            for ts, line in stream.get("values", []):
                lines.append({"ts": ts, "labels": labels, "line": str(line)[:300]})
                if len(lines) >= self.max_log_lines:
                    break
            if len(lines) >= self.max_log_lines:
                break
        return {"count": len(lines), "lines": lines}
