# Sentinel Infrastructure-as-Code Resource Dependency Graph
from typing import Dict, List, Set, Any, Optional

class ResourceNode:
    def __init__(self, resource_id: str, resource_type: str, properties: Dict[str, Any]) -> None:
        self.id = resource_id
        self.type = resource_type
        self.properties = properties
        self.edges_out: Dict[str, str] = {} # target_id -> relation
        self.edges_in: Dict[str, str] = {}  # source_id -> relation

class ResourceGraph:
    def __init__(self) -> None:
        self.nodes: Dict[str, ResourceNode] = {}

    def add_node(self, resource_id: str, resource_type: str, properties: Dict[str, Any]) -> None:
        if resource_id not in self.nodes:
            self.nodes[resource_id] = ResourceNode(resource_id, resource_type, properties)

    def add_edge(self, source_id: str, target_id: str, relation: str = "depends_on") -> None:
        if source_id in self.nodes and target_id in self.nodes:
            self.nodes[source_id].edges_out[target_id] = relation
            self.nodes[target_id].edges_in[source_id] = relation

    def get_dependencies(self, resource_id: str) -> List[str]:
        if resource_id in self.nodes:
            return list(self.nodes[resource_id].edges_out.keys())
        return []

    def get_dependents(self, resource_id: str) -> List[str]:
        if resource_id in self.nodes:
            return list(self.nodes[resource_id].edges_in.keys())
        return []

    def find_path(self, start_id: str, end_id: str) -> Optional[List[str]]:
        """BFS Path finder to trace configuration linkages."""
        if start_id not in self.nodes or end_id not in self.nodes:
            return None
        queue = [[start_id]]
        visited = {start_id}
        while queue:
            path = queue.pop(0)
            node_id = path[-1]
            if node_id == end_id:
                return path
            for neighbor in self.nodes[node_id].edges_out:
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append(path + [neighbor])
        return None
