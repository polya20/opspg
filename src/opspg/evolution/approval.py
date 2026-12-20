from __future__ import annotations
from opspg.models.evolution import MutationType, ProposalStatus
from opspg.store.base import GraphStore


def approve_mutation(store: GraphStore, proposal_id: str, approver_id: str) -> bool:
    """Human Approval Gate: promotes PENDING_APPROVAL proposal to ACTIVE graph."""
    proposal = store.get_proposal(proposal_id)
    if proposal is None or proposal.status != ProposalStatus.PENDING_APPROVAL:
        return False

    if proposal.mutation_type == MutationType.UPDATE_CONDITION:
        for edge in store.get_outgoing_edges(proposal.source_node_id, active_only=False):
            if edge.target_node_id == proposal.target_node_id:
                updated_attrs = edge.attributes.model_copy(
                    update={"condition_expr": proposal.payload["condition_expr"]}
                )
                store.add_edge(edge.model_copy(update={"attributes": updated_attrs}))
                break
    elif proposal.mutation_type == MutationType.ADD_PITFALL:
        for edge in store.get_outgoing_edges(proposal.source_node_id, active_only=False):
            if edge.target_node_id == proposal.target_node_id:
                updated_attrs = edge.attributes.model_copy(
                    update={"pitfalls": proposal.payload["pitfalls"]}
                )
                store.add_edge(edge.model_copy(update={"attributes": updated_attrs}))
                break

    proposal.status = ProposalStatus.APPROVED
    proposal.approver_id = approver_id
    store.save_proposal(proposal)
    if hasattr(store, "version"):
        store.version += 1
    return True
