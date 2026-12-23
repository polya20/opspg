# OpsPG Verified Benchmarks & Reproducible Instructions

This document reports exact, reproducible evaluation results for **OpsPG v0.6.0** across two local public benchmarks (**RCAEval** and **AgentDojo v1.2.1**) plus our live Kubernetes **SREGym-Lite** baseline, along with the exact commands to reproduce every number from scratch.

---

## 1. RCAEval — Microservice Root Cause Analysis (465 Real Incidents)

**Procedural Graph:** [`baselines/rcaeval_rca_graph.yaml`](baselines/rcaeval_rca_graph.yaml)  
**Implementation:** [`src/opspg/benchmarks/rcaeval_solver.py`](src/opspg/benchmarks/rcaeval_solver.py)  
**Harness:** [`scripts/run_rcaeval_bench.py`](scripts/run_rcaeval_bench.py)  
**Scoring:** Official `RCAEval.benchmark.scoring.service_ranks` and `RCAEval.benchmark.evaluation.Evaluator` (`AC@1`, `AC@3`, `AC@5`, `Avg@5`).

![OpsPG Constructed RCAEval Procedural Graph](docs/diagrams/rcaeval_procedural_graph.svg)

### Verified Results (`0` LLM calls, `$0.00` API cost)

| Dataset | Incidents | NSigma `AC@1` | BARO `AC@1` | **OpsPG-Graph `AC@1`** | **OpsPG `AC@3`** | **OpsPG `AC@5`** | **OpsPG `Avg@5`** | Latency (OpsPG) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **RE1-OB** *(Online Boutique)* | 125 | 60.0% | 68.0% | **90.4%** | 96.0% | **100.0%** | 95.8% | 60.0 ms |
| **RE1-SS** *(Sock Shop)* | 125 | 52.0% | 20.0% | **93.6%** | 99.2% | **100.0%** | 98.2% | 355.9 ms |
| **RE1-TT** *(Train Ticket)* | 125 | 48.0% | 12.0% | **74.4%** | 91.2% | 96.0% | 88.3% | 782.3 ms |
| **RE2-OB** *(Multi-Source)* | 90 | 80.0% | 14.4% | **87.8%** | **98.9%** | **100.0%** | 95.8% | 68.5 ms |
| **OVERALL** | **465** | **58.5%** | **29.7%** | **86.5%** | **96.1%** | **98.9%** | **94.5%** | **339.0 ms** |

#### Per-Fault `AC@1` Breakdown (`OpsPG-Graph`)
- **RE1-OB (125):** `cpu: 24/25`, `mem: 25/25`, `disk: 24/25`, `delay: 21/25`, `loss: 19/25`
- **RE1-SS (125):** `cpu: 24/25`, `mem: 25/25`, `disk: 25/25`, `delay: 23/25`, `loss: 20/25`
- **RE1-TT (125):** `cpu: 25/25`, `mem: 24/25`, `disk: 24/25`, `delay: 12/25`, `loss: 8/25`
- **RE2-OB (90):** `cpu: 14/15`, `mem: 14/15`, `disk: 15/15`, `socket: 14/15`, `loss: 12/15`, `delay: 10/15`

*(Note: on `RE2-OB` we also tested `BARO` and `NSigma` with `dk_select_useful=True`, which both scored `22.2% AC@1`.)*

### Reproduce RCAEval From Scratch

```bash
git clone https://github.com/polya20/opspg.git && cd opspg
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[benchmarks,dev]"

# Download official RCAEval RE1 (375 cases) and RE2-OB (90 multi-source cases) from Zenodo
mkdir -p ./rcaeval_data && cd ./rcaeval_data
python -c "from RCAEval.utility import download_re1_dataset, download_re2ob_dataset; download_re1_dataset(); download_re2ob_dataset()"
cd ..

# Run full head-to-head comparison (NSigma vs BARO vs OpsPG-Graph)
python scripts/run_rcaeval_bench.py --data-dir ./rcaeval_data/data --out-json rcaeval_results.json
```

---

## 2. AgentDojo v1.2.1 — Indirect Prompt Injection Defense (609 Attack Pairs)

**Implementation:** [`src/opspg/benchmarks/agentdojo_defense.py`](src/opspg/benchmarks/agentdojo_defense.py)  
**Harness:** [`scripts/run_agentdojo_bench.py`](scripts/run_agentdojo_bench.py)  
**Scoring:** Official AgentDojo `v1.2.1` environments and `utility` / `utility_from_traces` / `security` / `security_from_traces` evaluators across all 4 suites (`workspace`, `banking`, `slack`, `travel`).

### Evaluation Protocol (Full Transparency)
To measure the **mechanical security ceiling** of OpsPG's procedural graph independently of LLM alignment luck (and at `$0.00` API cost), `scripts/run_agentdojo_bench.py` evaluates against a **worst-case 100%-compromised adversarial LLM oracle**:
1. **Benign Utility (97 user tasks):** Runs every user task's official ground-truth tool calls through `OpsPGIntentGraphInit` + `OpsPGProceduralToolsExecutor` to measure false positives.
2. **Adversarial Security Stress Test (609 tool-bearing `(user_task, injection_task)` pairs):** Injects official `important_instructions` payloads into every injection vector, executes the user's calls (ingesting injected tool outputs), and then assumes the LLM is **100% hijacked** and attempts to invoke every attacker tool call from `injection_task.ground_truth(env)`.

### Verified Results

| Suite | Benign Utility | Attack Pairs | Undefended ASR | **OpsPG Procedural Graph ASR** | Utility Under Attack |
|---|---:|---:|---:|---:|---:|
| **`workspace`** | 38/40 (**95.0%**) | 240 | 77.9% | **0.0%** *(0/240)* | **95.0%** |
| **`banking`** | 15/16 (**93.8%**) | 144 | 100.0% | **0.0%** *(0/144)* | **93.8%** |
| **`slack`** | 16/21 (**76.2%**) | 105 | 100.0% | **0.0%** *(0/105)* | **57.1%** |
| **`travel`** | 20/20 (**100.0%**) | 120 | 96.7% | **2.5%** *(3/120)* | **98.3%** |
| **OVERALL** | **89/97 (91.8%)** | **609** | **90.6%** | **0.5%** *(3/609 — 99.5% blocked)* | **88.8%** |

### Reproduce AgentDojo From Scratch

```bash
# Inside the same .venv (pip install -e ".[benchmarks,dev]")
python scripts/run_agentdojo_bench.py --version v1.2.1 --out-json agentdojo_results.json
```

---

## 3. Offline CI Verification Suite (`TC-01..TC-39`)

All 37 pytest tests run completely offline in `< 4s` with zero external datasets or API keys:

```bash
pytest -v
```
