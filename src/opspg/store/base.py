from __future__ import annotations
from abc import ABC, abstractmethod
from typing import List, Optional
from opspg.models.graph import Edge, Node, NodeStatus, ProceduralGraph
from opspg.models.incident import TrajectoryStep
from opspg.models.evolution import GraphMutationProposal, RejectionRecord


class GraphStore(ABC):
    @abstractmethod
    def add_node(self, node: Node) -> None: ...

    @abstractmethod
    def get_node(self, node_id: str) -> Optional[Node]: ...

    @abstractmethod
    def update_node_status(self, node_id: str, status: NodeStatus) -> None: ...

    @abstractmethod
    def add_edge(self, edge: Edge) -> None: ...

    @abstractmethod
    def get_outgoing_edges(self, node_id: str, active_only: bool = True) -> List[Edge]: ...

    @abstractmethod
    def get_graph(self) -> ProceduralGraph: ...

    @abstractmethod
    def append_trajectory(self, step: TrajectoryStep) -> None: ...

    @abstractmethod
    def get_trajectories(self, incident_id: Optional[str] = None) -> List[TrajectoryStep]: ...

    @abstractmethod
    def add_rejection(self, record: RejectionRecord) -> None: ...

    @abstractmethod
    def is_rejected(self, signature: str) -> bool: ...

    @abstractmethod
    def save_proposal(self, proposal: GraphMutationProposal) -> None: ...

    @abstractmethod
    def get_proposal(self, proposal_id: str) -> Optional[GraphMutationProposal]: ...
