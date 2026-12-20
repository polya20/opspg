from __future__ import annotations

import itertools
from typing import Any, Dict, List, Optional
import httpx


class MCPToolClient:
    """Minimal JSON-RPC 2.0 HTTP client for SREGym MCP servers (Prometheus, Jaeger, Loki, K8s)."""

    def __init__(
        self,
        endpoint_url: str,
        http_client: Optional[httpx.Client] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.endpoint_url = endpoint_url.rstrip("/")
        self._client = http_client or httpx.Client(timeout=20.0)
        self._headers = {"Content-Type": "application/json", **(headers or {})}
        self._id_counter = itertools.count(1)

    def _rpc(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        req_id = next(self._id_counter)
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        resp = self._client.post(self.endpoint_url, headers=self._headers, json=payload)
        resp.raise_for_status()
        body = resp.json()
        if "error" in body and body["error"] is not None:
            raise RuntimeError(f"MCP error from {self.endpoint_url}: {body['error']}")
        return body.get("result", {})

    def list_tools(self) -> List[Dict[str, Any]]:
        result = self._rpc("tools/list", {})
        return list(result.get("tools", []))

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        return self._rpc("tools/call", {"name": name, "arguments": arguments})
