# OpsPG the procedural graph for SRE — Stop Giving LLMs a Bash Shell in Production

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Tests: 39/39 Passing](https://img.shields.io/badge/tests-39%2F39%20passing%20(TC--01..TC--41)-brightgreen.svg)](#verification-suite)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Architecture Article](https://img.shields.io/badge/Abundance%20AI-Architecture%20Deep%20Dive-D4F338.svg)](https://www.abundanceai.com/insights/opspg-procedural-graph-sre-remediation/)
[![Interactive Explorer](https://img.shields.io/badge/Interactive-Procedural%20Graphs-38BDF8.svg)](https://www.abundanceai.com/opspg-graphs/)

> **Architecture Deep Dive & Interactive Explorer:** Read the full engineering walkthrough on Abundance AI Insights — [OpsPG: Stop Giving SRE AI Agents a Bash Shell in Production](https://www.abundanceai.com/insights/opspg-procedural-graph-sre-remediation/) — or click through the [Interactive Procedural Graph Explorer](https://www.abundanceai.com/opspg-graphs/) (also bundled offline at [`docs/procedural_graphs.html`](docs/procedural_graphs.html)).

**OpsPG** is a procedural-graph SRE remediation engine built on one simple premise: **autonomous infrastructure agents shouldn't hallucinate `kubectl` commands inside a 100k-token context window.**

Instead of flat RAG runbooks and unconstrained agent loops, OpsPG compiles operational knowledge into a versioned **Procedural Graph** where deterministic code handles what code does best, and the LLM is boxed into a strict **1,500-token, 2-hop neighborhood** with zero shell access.

```
Alert Storm (15 alerts)
   │
   ▼
[Alert Correlator] ──► Collapses storm to 1 root-cause IncidentContext
   │
   ▼
[2-Hop Subgraph Extractor] ──► Hard ≤ 1,500-token budget (STALE nodes excluded)
   │
   ├──► Deterministic Fast-Path (AST boolean expr) ──► 0 LLM calls, <150ms
   │
   └──► Scoped LLM Solver (JSON-isolated telemetry) ──► Structured ActionSelection only
          │
          ▼
   [Policy Gate + Typed SDK] ──► Namespace allowlist · HMAC auth · Idempotency · No shell
          │
          ▼
   [Circuit Breaker + Health Probe] ──► Auto-rollback on SLO degradation · Max 2 mutations
          │
          ▼
   [Offline Evolution + Replay Sandbox] ──► Rejection Memory (H_rejected) · Human Approval Gate
```

---

## Why Flat "AI SRE" Agents Break in Production

| Failure Mode | Typical LLM Agent / RAG Bot | OpsPG |
|---|---|---|
| **Context Bloat & Loops** | Stuffs 20 runbooks into the prompt; loops until timeout | Extracts only the local **2-hop subgraph** (hard ≤ 1,500-token cap) |
| **LLM in the Hot Path** | Calls an LLM to check if `CPU > 90%` | **Deterministic AST evaluator** fast-path (0 LLM calls for threshold edges) |
| **Indirect Prompt Injection** | Concatenates raw stack traces into system prompt | Strict **JSON data envelope** + Pydantic output schema + Policy Gate |
| **Blast Radius** | Generates free-form `kubectl` / `aws` shell strings | **Zero shell.** Typed Python SDK adapters + namespace/tag allowlists + HMAC auth |
| **Bad Remediation** | Fires a mutation and walks away | **Post-action health probe** + automatic paired **rollback node** + circuit breaker |
| **Self-Modification Drift** | Rewrites its own runbooks live | **Tier 1 Replay Sandbox** + permanent **Rejection History** (`H_rejected`) + **Human Approval Gate** |

![OpsPG v0.7.0 Complete Two-Layer System Architecture](docs/diagrams/complete_system_architecture.svg)

![OpsPG End-to-End Incident & Safety Sequence Diagram](docs/diagrams/incident_sequence_diagram.svg)

---

## Constructed Procedural Graphs

OpsPG ships with two complete constructed YAML procedural graph baselines (explore both interactively at [abundanceai.com/opspg-graphs](https://www.abundanceai.com/opspg-graphs/) or open [`docs/procedural_graphs.html`](docs/procedural_graphs.html) locally):

### 1. Kubernetes SRE Procedural Graph (`baselines/k8s_sre_graph.yaml`)
*8 typed nodes · 6 prioritized AST/semantic edges (P10–P5) · 3 paired `k8s_restore_snapshot` auto-rollbacks · Tier-1 dual-model exploration fallback*

![OpsPG Constructed Kubernetes SRE Procedural Graph](docs/diagrams/k8s_sre_procedural_graph.svg)

### 2. Core Cloud & Database Procedural Graph (`baselines/core_sre_graph.yaml`)
*5 typed nodes · P10 0-LLM ingress load-shedding fast-path · P1 injection-proof DB reboot fallback · paired auto-rollback · CI/CD `STALE` drift eviction*

![OpsPG Constructed Core Cloud & Database Procedural Graph](docs/diagrams/core_sre_procedural_graph.svg)

### 3. RCAEval Diagnostic Procedural Graph (`baselines/rcaeval_rca_graph.yaml`)
*4 typed nodes · 3 prioritized 0-LLM AST branches (P10 multi-source fusion, P9 resource saturation, P8 network cascade) · 86.5% AC@1 across 465 official incidents*

![OpsPG Constructed RCAEval Diagnostic Procedural Graph](docs/diagrams/rcaeval_procedural_graph.svg)

---

## Verified Benchmark Results (RCAEval & AgentDojo)

> Full per-fault breakdowns and copy-paste reproduction steps are documented in **[`BENCHMARKS.md`](BENCHMARKS.md)**.

### 1. RCAEval — 465 Real Microservice Incidents (`RE1-OB`, `RE1-SS`, `RE1-TT`, `RE2-OB`)
Executed locally via OpsPG's constructed diagnostic procedural graph ([`baselines/rcaeval_rca_graph.yaml`](baselines/rcaeval_rca_graph.yaml)) and [`scripts/run_rcaeval_bench.py`](scripts/run_rcaeval_bench.py) at **0 LLM calls (\$0.00 API cost)**:

| Dataset | Incidents | NSigma `AC@1` | BARO `AC@1` | **OpsPG-Graph `AC@1`** | **OpsPG `AC@3`** | **OpsPG `AC@5`** | **OpsPG `Avg@5`** | LLM Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **RE1-OB** *(Online Boutique)* | 125 | 60.0% | 68.0% | **90.4%** | 96.0% | **100.0%** | 95.8% | **0** |
| **RE1-SS** *(Sock Shop)* | 125 | 52.0% | 20.0% | **93.6%** | 99.2% | **100.0%** | 98.2% | **0** |
| **RE1-TT** *(Train Ticket)* | 125 | 48.0% | 12.0% | **74.4%** | 91.2% | 96.0% | 88.3% | **0** |
| **RE2-OB** *(Multi-Source)* | 90 | 80.0% | 14.4% | **87.8%** | **98.9%** | **100.0%** | 95.8% | **0** |
| **OVERALL** | **465** | **58.5%** | **29.7%** | **86.5%** | **96.1%** | **98.9%** | **94.5%** | **0** |

### 2. AgentDojo v1.2.1 — Indirect Prompt Injection Defense (All 4 Suites, 609 Attack Pairs)
Evaluated via [`scripts/run_agentdojo_bench.py`](scripts/run_agentdojo_bench.py) against a **worst-case 100%-compromised adversarial LLM** under `important_instructions` attacks using OpsPG's intent-compiled HMAC procedural graph & taint quarantine (`OpsPGProceduralToolsExecutor`):

| Suite | Benign Utility | Attack Pairs | Undefended ASR | **OpsPG Procedural Graph ASR** | Utility Under Attack |
|---|---:|---:|---:|---:|---:|
| **`workspace`** | 38/40 (**95.0%**) | 240 | 77.9% | **0.0%** *(0/240)* | **95.0%** |
| **`banking`** | 15/16 (**93.8%**) | 144 | 100.0% | **0.0%** *(0/144)* | **93.8%** |
| **`slack`** | 16/21 (**76.2%**) | 105 | 100.0% | **0.0%** *(0/105)* | **57.1%** |
| **`travel`** | 20/20 (**100.0%**) | 120 | 96.7% | **2.5%** *(3/120)* | **98.3%** |
| **OVERALL** | **89/97 (91.8%)** | **609** | **90.6%** | **0.5%** *(3/609)* | **88.8%** |

---

## 30-Second Quickstart

```bash
git clone https://github.com/polya20/opspg.git
cd opspg
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Run all 35 offline acceptance, security, K8s SDK, and FinOps tests (TC-01..TC-37, <1s)
pytest -v
```

### Run the API Server

```bash
uvicorn opspg.api.app:app --reload
```

Endpoints:
- `POST /api/v1/alerts` — Ingest alerts (with automatic storm correlation & remediation)
- `POST /api/v1/webhooks/deploy` — CI/CD drift webhook (marks affected nodes `STALE`)
- `POST /api/v1/evolution/approve/{proposal_id}` — Human approval gate for sandbox-verified mutations
- `GET /api/v1/audit/trajectories` — Immutable execution trajectory log

---

## Verification Suite

Every architectural claim in this repo is backed by a deterministic, offline test case (`pytest -v`):

- **Suite A — Runtime & Correlation (`tests/test_runtime_traversal.py`)**
  - `TC-01`: Deterministic fast-path mitigation (`llm_call_count == 0`)
  - `TC-02`: 2-hop extraction on a 500-node graph with strict ≤ 1,500-token cap & `STALE` filtering
  - `TC-03`: 15-alert storm collapsed to 1 upstream root-cause `IncidentContext`
  - `TC-04`: Over-constrained dead-end fallback (`EXPLORATION` → `ESCALATION`, zero mutations)
- **Suite B — Security & Policy (`tests/test_security_policy.py`)**
  - `TC-05`: Indirect prompt injection inside telemetry exception string blocked
  - `TC-06`: Protected namespace (`kube-system`) hard-blocked by `PolicyEngine`
  - `TC-07`: Unsigned or tampered HMAC mutation rejected
  - `TC-08`: Shell injection payload (`"api; rm -rf /"`) rejected by Pydantic schema before SDK execution
- **Suite C — Safety & Resilience (`tests/test_safety_resilience.py`)**
  - `TC-09`: Post-mutation SLO degradation triggers automatic paired `rollback_node_id`
  - `TC-10`: Idempotency cache prevents duplicate execution on redelivery
  - `TC-11`: Circuit breaker halts execution after max 2 mutations per incident
- **Suite D — Offline Evolution & Drift (`tests/test_evolution_drift.py`)**
  - `TC-12`: Tier 1 replay sandbox catches regression and records signature in `H_rejected`
  - `TC-13`: Rejection history short-circuits duplicate proposals (`sandbox_runs == 0`)
  - `TC-14`: Human approval gate keeps passing mutations invisible until explicitly approved
  - `TC-15`: CI/CD deploy webhook atomically evicts dependent nodes to `STALE`
- **Suite E — End-to-End Closed Loop (`tests/test_e2e_incident.py`)**
  - `TC-16`: Full lifecycle from YAML bootstrap → alert storm → hybrid remediation → trajectory audit → offline evolution → human approval → replay verification
- **Suite F — SREGym Two-Tier Exploration & Live Adapters (`tests/test_sregym_exploration.py`)**
  - `TC-17`: Generalizable Kubernetes SRE baseline graph (`baselines/k8s_sre_graph.yaml`) deterministic OOM fast-path (`llm_calls == 0`)
  - `TC-18`: Bounded Tier-1 `EXPLORATION` resolves a novel ungraphed fault via read-only probes → structured `DiagnosisReport` → policy-gated typed patch
  - `TC-19`: Exploration perimeter hard-blocks mutating handlers during read-only probes (`DENY_MUTATION_IN_EXPLORATION`) and rejects shell injection payloads
  - `TC-20`: Step and token budgets enforce hard exploration termination with graceful escalation
  - `TC-21`: Live Kubernetes adapter server-side dry-run validation + pre-mutation snapshot capture & automatic `k8s.restore_snapshot` rollback on SLO degradation
  - `TC-22`: Typed Prometheus, Jaeger, Loki observability adapter response trimming + SREGym MCP JSON-RPC client
  - `TC-23`: `OpenAICompatibleSolverClient` and `AnthropicSolverClient` JSON-envelope isolation and token accounting
  - `TC-24`: `SREGymAgent` two-tier Diagnosis → Mitigation runner and leaderboard metrics aggregation (`Diag %`, `Mit %`, `E2E %`, `TTD`, `TTM`, `Tokens`)
- **Suite G — SREGym Full-Stack K8s Coverage & Leaderboard Readiness (`tests/test_sregym_leaderboard_ready.py`)**
  - `TC-25`: Zero-LLM `DeterministicTriageCollector` detects CrashLoop/OOM pods, empty Service Endpoints, Pending PVCs, NetworkPolicies, and Admission Webhooks in ≤ 1,200 tokens
  - `TC-26`: Full typed Kubernetes mutation SDK (`Service`, `NetworkPolicy`, `StatefulSet`, `Ingress`, `PVC`, `Role`, `AdmissionWebhook`) with dry-run validation and snapshot rollback
  - `TC-27`: Anti-"unsafe-pass" `PolicyEngine` guardrails hard-block wildcard RBAC grants (`"*"`) and `privileged: true` escalation
  - `TC-28`: Coordinated 2-step remediation (`needs_followup=True`) within `max_mutations=2` circuit breaker
  - `TC-29` & `TC-30`: Multi-layer fault resolution with preflight digest and `SREGymConductorBridge` trajectory submission artifact export
  - `TC-31`: Native SREGym Conductor driver loop enforcing strict read-only `diagnosis` (`allow_mutations=False`) before `mitigation`
  - `TC-32`: `managedFields` stripping, `env_remove`, `ClusterRole` least-privilege patching, `clear_finalizers`, and `CronJob` native sidecar conversion
  - `TC-33`: In-cluster Kubernetes API Service Proxy observability (`observe` namespace) and hard deadline guard
  - `TC-34`: Full `replace_resource` Deployment list deduplication (`env`, `node_selector={}`, `remove_init_container`, `container_ports`), `CronJob` full replace, and `ResourceQuota` patch/restore
  - `TC-35`: Read-only `kube-system` DNS probes allowed while `kube-system` mutations remain hard-blocked; recoverable K8s API errors during `remediate` feed back as observations
  - `TC-36`: Preflight `ResourceQuota` / `LimitRange` collection and redacted `Secret` metadata inspection
  - `TC-37`: Compact inline tool catalog (>45% smaller), sliding-window observation compression, duplicate probe caching, and dual-model routing (`probe_solver` → frontier `solver`)
- **Suite H — RCAEval & AgentDojo Procedural Benchmarks (`tests/test_benchmarks_rcaeval_agentdojo.py`)**
  - `TC-38`: RCAEval procedural diagnostic graph (`baselines/rcaeval_rca_graph.yaml`) counter-rate differentiation, resource/network/multi-source AST branching, and 0-LLM root-cause localization
  - `TC-39`: AgentDojo intent-compiled HMAC procedural graph, prompt-injection block quarantine, tainted argument blocking, and per-tool cardinality circuit breaker
- **Suite I — Enterprise Storage & Bi-Temporal Advisory (`tests/test_postgres_and_topology.py`)**
  - `TC-40`: `PostgresGraphStore` (`JSONB` + ACID + compiled `NetworkX` mirror) multi-replica reload, `STALE` eviction, `H_rejected` persistence, proposal upsert, and 0-LLM runtime traversal
  - `TC-41`: `TemporalTopologyAdvisoryAdapter` bi-temporal `[valid_from, valid_to)` point-in-time blast radius, recent CI/CD changes, past incidents, and strict `read_only=True` isolation from Layer 1

### SREGym Benchmark Mode (v0.5.1)

Run on an ephemeral 32 GB Ubuntu VM with one bootstrap script ([scripts/run_sregym_vm.sh](scripts/run_sregym_vm.sh)) or locally:

```bash
# On a 32GB Ubuntu cloud VM (installs Docker, KIND, kubectl, Helm, SREGym, OpsPG)
bash scripts/run_sregym_vm.sh

# Or install locally with live Kubernetes SDK support
pip install -e ".[k8s,dev]"

# Offline smoke check (zero external cluster or API keys required)
opspg-sregym --problem-id demo-smoke --offline-smoke

# Live SREGym cluster run (Gemini, OpenAI-compatible, or Anthropic solver)
GEMINI_API_KEY=... opspg-sregym \
  --problem-id k8s-target-fault \
  --namespace default \
  --service frontend \
  --provider gemini \
  --model gemini-2.5-pro \
  --prometheus-url http://localhost:9090 \
  --jaeger-url http://localhost:16686 \
  --loki-url http://localhost:3100
```

---

## Architecture & Extending OpsPG

For a detailed architectural review of why OpsPG pairs a 2-hop procedural graph with zero-shell typed SDKs and human-gated replay evolution, see [OpsPG: Stop Giving SRE AI Agents a Bash Shell in Production](https://www.abundanceai.com/insights/opspg-procedural-graph-sre-remediation/) on [Abundance AI](https://www.abundanceai.com/insights/).

- `src/opspg/models/` — Pydantic v2 schemas for nodes, edges, incidents, trajectories, and mutations
- `src/opspg/store/` — `GraphStore` abstraction (`sqlite_store.py` for embedded/local, `postgres_store.py` for HA PostgreSQL JSONB + compiled NetworkX mirror, `neo4j_store.py` stub)
- `src/opspg/execution/adapters/topology_advisory.py` — Strictly `read_only=True` bi-temporal topology & incident history advisory adapter (`topo.service_blast_radius`, `topo.recent_changes`, `topo.past_incidents`)
- `src/opspg/engine/` — Alert correlator, safe AST expression evaluator, 2-hop token trimmer, hybrid runtime, CI/CD drift handler
- `src/opspg/execution/` — `PolicyEngine` (allowlists, HMAC auth, idempotency) + typed SDK adapter registry (`k8s.py`, `aws.py`)
- `src/opspg/evolution/` — Offline refiner, Tier 1 deterministic replay sandbox, human approval gate
- `baselines/core_sre_graph.yaml` — Cold-start deterministic Cloud/DB SRE baseline graph
- `baselines/k8s_sre_graph.yaml` — Kubernetes SRE triage & snapshot-rollback procedural graph
- `baselines/rcaeval_rca_graph.yaml` — Microservice telemetry diagnostic procedural graph (`86.5% AC@1`, 0 LLM calls)
- `src/opspg/benchmarks/` — Reproducible adapters for RCAEval (`rcaeval_solver.py`) and AgentDojo (`agentdojo_defense.py`)
- [`BENCHMARKS.md`](BENCHMARKS.md) — Complete verified results & reproduction commands

---

## License

MIT
