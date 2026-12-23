from __future__ import annotations

import sqlite3
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from pydantic import BaseModel, Field, field_validator


def _parse_iso(ts: Optional[str]) -> datetime:
    if not ts:
        return datetime.now(timezone.utc)
    cleaned = ts.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _validate_service_name(v: str) -> str:
    cleaned = v.strip()
    if not cleaned or any(ch in cleaned for ch in (";", "|", "&", "`", "$", "\n", "\r")):
        raise ValueError(f"Invalid service identifier: '{v}'")
    return cleaned


class RecentChangesInput(BaseModel):
    service: str
    window_hours: int = Field(default=24, ge=1, le=720)
    as_of: Optional[str] = Field(default=None, description="ISO-8601 point-in-time timestamp")
    include_dependencies: bool = Field(default=True)

    @field_validator("service")
    @classmethod
    def check_svc(cls, v: str) -> str:
        return _validate_service_name(v)


class BlastRadiusInput(BaseModel):
    service: str
    as_of: Optional[str] = Field(default=None, description="ISO-8601 point-in-time timestamp")
    max_hops: int = Field(default=2, ge=1, le=5)

    @field_validator("service")
    @classmethod
    def check_svc(cls, v: str) -> str:
        return _validate_service_name(v)


class PastIncidentsInput(BaseModel):
    service: str
    limit: int = Field(default=5, ge=1, le=20)
    include_dependencies: bool = Field(default=True)

    @field_validator("service")
    @classmethod
    def check_svc(cls, v: str) -> str:
        return _validate_service_name(v)


class TemporalTopologyAdvisoryAdapter:
    """Strictly READ-ONLY bi-temporal service topology & incident history advisory store.

    Implements the Two-Layer Separation pattern:
      - Layer 1 (Executable Procedural Graph): Git-versioned YAML + SQLite/Postgres DAG.
      - Layer 2 (This Adapter): Bi-temporal CMDB edges `[valid_from, valid_to)`, deploy
        changes, and past incident summaries exposed strictly as `read_only=True` advisory
        tools to Tier-1 exploration and OfflineRefiner—never mutating executable runbooks.

    Uses embedded SQLite by default (zero server required) and mirrors KuzuDB/Cypher
    bi-temporal edge semantics cleanly.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS topo_edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_service TEXT NOT NULL,
                target_service TEXT NOT NULL,
                relation TEXT NOT NULL DEFAULT 'calls',
                valid_from TEXT NOT NULL,
                valid_to TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_topo_src ON topo_edges (source_service);
            CREATE INDEX IF NOT EXISTS idx_topo_tgt ON topo_edges (target_service);

            CREATE TABLE IF NOT EXISTS topo_changes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                change_type TEXT NOT NULL,
                summary TEXT NOT NULL,
                commit_sha TEXT,
                occurred_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_changes_svc ON topo_changes (service);

            CREATE TABLE IF NOT EXISTS topo_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                service TEXT NOT NULL,
                fault_category TEXT NOT NULL,
                root_cause TEXT NOT NULL,
                resolution TEXT NOT NULL,
                occurred_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_inc_svc ON topo_incidents (service);
            """
        )
        self.conn.commit()

    # ------------------------------------------------------------------
    # Ingestion methods (called out-of-band by CI/CD or CMDB sync, NEVER exposed as agent tools)
    # ------------------------------------------------------------------
    def record_dependency(
        self,
        source_service: str,
        target_service: str,
        *,
        relation: str = "calls",
        valid_from: str,
        valid_to: Optional[str] = None,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO topo_edges (source_service, target_service, relation, valid_from, valid_to)
            VALUES (?, ?, ?, ?, ?)
            """,
            (source_service, target_service, relation, _parse_iso(valid_from).isoformat(), _parse_iso(valid_to).isoformat() if valid_to else None),
        )
        self.conn.commit()

    def invalidate_dependency(self, source_service: str, target_service: str, *, valid_to: str) -> None:
        self.conn.execute(
            """
            UPDATE topo_edges
            SET valid_to = ?
            WHERE source_service = ? AND target_service = ? AND valid_to IS NULL
            """,
            (_parse_iso(valid_to).isoformat(), source_service, target_service),
        )
        self.conn.commit()

    def record_change(
        self,
        service: str,
        change_type: str,
        summary: str,
        *,
        commit_sha: Optional[str] = None,
        occurred_at: str,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO topo_changes (service, change_type, summary, commit_sha, occurred_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (service, change_type, summary, commit_sha, _parse_iso(occurred_at).isoformat()),
        )
        self.conn.commit()

    def record_incident(
        self,
        incident_id: str,
        service: str,
        fault_category: str,
        root_cause: str,
        resolution: str,
        *,
        occurred_at: str,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO topo_incidents (incident_id, service, fault_category, root_cause, resolution, occurred_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (incident_id, service, fault_category, root_cause, resolution, _parse_iso(occurred_at).isoformat()),
        )
        self.conn.commit()

    # ------------------------------------------------------------------
    # Internal point-in-time graph helpers
    # ------------------------------------------------------------------
    def _active_edges_at(self, as_of_dt: datetime) -> List[tuple[str, str, str]]:
        iso_t = as_of_dt.isoformat()
        rows = self.conn.execute(
            """
            SELECT source_service, target_service, relation
            FROM topo_edges
            WHERE valid_from <= ? AND (valid_to IS NULL OR valid_to > ?)
            """,
            (iso_t, iso_t),
        ).fetchall()
        return [(r[0], r[1], r[2]) for r in rows]

    def _bfs_neighbors(self, service: str, edges: List[tuple[str, str, str]], max_hops: int, *, reverse: bool) -> List[str]:
        adj: Dict[str, List[str]] = {}
        for src, tgt, _ in edges:
            if reverse:
                adj.setdefault(tgt, []).append(src)
            else:
                adj.setdefault(src, []).append(tgt)
        visited: Set[str] = {service}
        ordered: List[str] = []
        q: deque[tuple[str, int]] = deque([(service, 0)])
        while q:
            curr, depth = q.popleft()
            if depth >= max_hops:
                continue
            for nxt in sorted(set(adj.get(curr, []))):
                if nxt not in visited:
                    visited.add(nxt)
                    ordered.append(nxt)
                    q.append((nxt, depth + 1))
        return ordered

    # ------------------------------------------------------------------
    # Strictly READ-ONLY agent advisory tools
    # ------------------------------------------------------------------
    def service_blast_radius(self, args: BlastRadiusInput) -> Dict[str, Any]:
        as_of_dt = _parse_iso(args.as_of)
        edges = self._active_edges_at(as_of_dt)
        downstream = self._bfs_neighbors(args.service, edges, args.max_hops, reverse=False)
        upstream = self._bfs_neighbors(args.service, edges, args.max_hops, reverse=True)
        return {
            "advisory_only": True,
            "service": args.service,
            "as_of": as_of_dt.isoformat(),
            "downstream_dependencies": downstream,
            "upstream_callers": upstream,
            "active_edge_count": len(edges),
        }

    def recent_changes(self, args: RecentChangesInput) -> Dict[str, Any]:
        as_of_dt = _parse_iso(args.as_of)
        since_dt = as_of_dt - timedelta(hours=args.window_hours)
        targets = [args.service]
        if args.include_dependencies:
            edges = self._active_edges_at(as_of_dt)
            targets.extend(self._bfs_neighbors(args.service, edges, max_hops=2, reverse=False))
        unique_targets = list(dict.fromkeys(targets))
        placeholders = ",".join("?" for _ in unique_targets)
        rows = self.conn.execute(
            f"""
            SELECT service, change_type, summary, commit_sha, occurred_at
            FROM topo_changes
            WHERE service IN ({placeholders}) AND occurred_at >= ? AND occurred_at <= ?
            ORDER BY occurred_at DESC
            LIMIT 25
            """,
            (*unique_targets, since_dt.isoformat(), as_of_dt.isoformat()),
        ).fetchall()
        return {
            "advisory_only": True,
            "service": args.service,
            "as_of": as_of_dt.isoformat(),
            "window_hours": args.window_hours,
            "scoped_services": unique_targets,
            "changes": [
                {
                    "service": r[0],
                    "change_type": r[1],
                    "summary": r[2],
                    "commit_sha": r[3],
                    "occurred_at": r[4],
                }
                for r in rows
            ],
        }

    def past_incidents(self, args: PastIncidentsInput) -> Dict[str, Any]:
        as_of_dt = datetime.now(timezone.utc)
        targets = [args.service]
        if args.include_dependencies:
            edges = self._active_edges_at(as_of_dt)
            targets.extend(self._bfs_neighbors(args.service, edges, max_hops=2, reverse=False))
        unique_targets = list(dict.fromkeys(targets))
        placeholders = ",".join("?" for _ in unique_targets)
        rows = self.conn.execute(
            f"""
            SELECT incident_id, service, fault_category, root_cause, resolution, occurred_at
            FROM topo_incidents
            WHERE service IN ({placeholders})
            ORDER BY occurred_at DESC
            LIMIT ?
            """,
            (*unique_targets, args.limit),
        ).fetchall()
        return {
            "advisory_only": True,
            "service": args.service,
            "scoped_services": unique_targets,
            "incidents": [
                {
                    "incident_id": r[0],
                    "service": r[1],
                    "fault_category": r[2],
                    "root_cause": r[3],
                    "resolution": r[4],
                    "occurred_at": r[5],
                }
                for r in rows
            ],
        }
