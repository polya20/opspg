from pathlib import Path
import pytest
from opspg.engine.solver import StubSolverClient
from opspg.execution.policy import PolicyEngine
from opspg.execution.registry import AdapterRegistry
from opspg.ingestion.bootstrap import load_baseline_graph
from opspg.store.sqlite_store import SQLiteGraphStore

BASELINE_YAML = Path(__file__).resolve().parents[1] / "baselines" / "core_sre_graph.yaml"


@pytest.fixture
def seeded_store() -> SQLiteGraphStore:
    store = SQLiteGraphStore(":memory:")
    load_baseline_graph(store, BASELINE_YAML)
    return store


@pytest.fixture
def policy() -> PolicyEngine:
    return PolicyEngine(hmac_secret="test-hmac-secret")


@pytest.fixture
def registry() -> AdapterRegistry:
    return AdapterRegistry()


@pytest.fixture
def stub_solver() -> StubSolverClient:
    return StubSolverClient()
