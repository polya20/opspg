from __future__ import annotations
from typing import List
from opspg.evolution.sandbox import RegressionCase, ReplaySandbox
from opspg.models.evolution import (
    GraphMutationProposal,
    ProposalStatus,
    RejectionRecord,
    SandboxResult,
)
from opspg.store.base import GraphStore


class OfflineRefiner:
    def __init__(self, store: GraphStore, sandbox: ReplaySandbox):
        self.store = store
        self.sandbox = sandbox

    def submit_proposal(
        self, proposal: GraphMutationProposal, regression_corpus: List[RegressionCase]
    ) -> SandboxResult:
        sig = proposal.signature()
        # Check H_rejected BEFORE running sandbox
        if self.store.is_rejected(sig):
            proposal.status = ProposalStatus.REJECTED
            self.store.save_proposal(proposal)
            return SandboxResult(
                passed=False,
                details="Short-circuited by Rejection History (H_rejected)",
            )

        result = self.sandbox.validate(proposal, regression_corpus)
        if not result.passed:
            proposal.status = ProposalStatus.REJECTED
            self.store.save_proposal(proposal)
            self.store.add_rejection(
                RejectionRecord(
                    signature=sig,
                    proposal_id=proposal.proposal_id,
                    reason=result.details,
                )
            )
            return result

        # Passing mutations are strictly held in PENDING_APPROVAL
        proposal.status = ProposalStatus.PENDING_APPROVAL
        self.store.save_proposal(proposal)
        return result
