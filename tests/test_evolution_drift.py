from opspg.engine.drift import handle_deploy_drift
from opspg.engine.subgraph import extract_2_hop_subgraph
from opspg.evolution.approval import approve_mutation
from opspg.evolution.refiner import OfflineRefiner
from opspg.evolution.sandbox import RegressionCase, ReplaySandbox
from opspg.models.evolution import GraphMutationProposal, MutationType, ProposalStatus
from opspg.models.graph import NodeStatus


def test_tc12_and_tc13_replay_sandbox_and_rejection_memory(seeded_store):
    sandbox = ReplaySandbox(seeded_store)
    refiner = OfflineRefiner(seeded_store, sandbox)

    regression_corpus = [
        RegressionCase(
            name="normal_load_test_must_not_throttle",
            source_node_id="proc_detect_db_spike",
            telemetry={"db_cpu": 65, "ingress_rps": 6000},
            expected_target_id=None,
        )
    ]

    bad_proposal = GraphMutationProposal(
        proposal_id="prop-bad-1",
        mutation_type=MutationType.UPDATE_CONDITION,
        source_node_id="proc_detect_db_spike",
        target_node_id="proc_throttle_ingress",
        payload={"condition_expr": "telemetry.db_cpu > 50 and telemetry.ingress_rps > 5000"},
    )

    # TC-12: Replay sandbox catches regression and logs to H_rejected
    res1 = refiner.submit_proposal(bad_proposal, regression_corpus)
    assert not res1.passed
    assert res1.failed_case == "normal_load_test_must_not_throttle"
    assert seeded_store.is_rejected(bad_proposal.signature())
    assert sandbox.run_count == 1

    # TC-13: Duplicate proposal is short-circuited without re-running sandbox
    duplicate = bad_proposal.model_copy(update={"proposal_id": "prop-bad-2"})
    res2 = refiner.submit_proposal(duplicate, regression_corpus)
    assert not res2.passed
    assert "H_rejected" in res2.details
    assert sandbox.run_count == 1  # Zero additional sandbox runs


def test_tc14_human_approval_gate_enforcement(seeded_store):
    sandbox = ReplaySandbox(seeded_store)
    refiner = OfflineRefiner(seeded_store, sandbox)

    good_proposal = GraphMutationProposal(
        proposal_id="prop-good-1",
        mutation_type=MutationType.UPDATE_CONDITION,
        source_node_id="proc_detect_db_spike",
        target_node_id="proc_throttle_ingress",
        payload={"condition_expr": "telemetry.db_cpu > 85 and telemetry.ingress_rps > 5000"},
    )
    corpus = [
        RegressionCase("normal_load", "proc_detect_db_spike", {"db_cpu": 65, "ingress_rps": 6000}, None),
        RegressionCase("real_spike", "proc_detect_db_spike", {"db_cpu": 88, "ingress_rps": 6000}, "proc_throttle_ingress"),
    ]
    res = refiner.submit_proposal(good_proposal, corpus)
    assert res.passed
    assert seeded_store.get_proposal("prop-good-1").status == ProposalStatus.PENDING_APPROVAL

    # Live graph still has old condition (> 90) until human approves
    live_edge = [e for e in seeded_store.get_outgoing_edges("proc_detect_db_spike") if e.target_node_id == "proc_throttle_ingress"][0]
    assert "> 90" in live_edge.attributes.condition_expr

    # Human approves
    assert approve_mutation(seeded_store, "prop-good-1", approver_id="sre_lead")
    updated_edge = [e for e in seeded_store.get_outgoing_edges("proc_detect_db_spike") if e.target_node_id == "proc_throttle_ingress"][0]
    assert "> 85" in updated_edge.attributes.condition_expr


def test_tc15_cicd_structural_drift_eviction(seeded_store):
    evicted = handle_deploy_drift(seeded_store, removed_components=["legacy-redis-pool"])
    assert "proc_check_redis_pool" in evicted
    assert seeded_store.get_node("proc_check_redis_pool").status == NodeStatus.STALE

    pg, _ = extract_2_hop_subgraph(seeded_store, "proc_check_redis_pool")
    assert len(pg.nodes) == 0
