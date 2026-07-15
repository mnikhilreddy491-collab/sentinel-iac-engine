# MRO Graph Visualizer and Exporter (ASCII / DOT / Cytoscape formats)
from typing import Callable, Dict, List, Set, Any

class GraphVisualizer:
    def __init__(self, linearizer_func: Callable[[str], List[str]]) -> None:
        self.get_mro = linearizer_func

    def format_mro_ascii(self, start_policy_id: str) -> str:
        """Return ASCII tree representing policy inheritance resolution hierarchy."""
        mro = self.get_mro(start_policy_id)
        if not mro:
            return "No MRO Resolved"
        lines = []
        for idx, node in enumerate(mro):
            if idx == 0:
                lines.append(f"[*] {node}")
            else:
                lines.append(f"└── {node}")
        return "\n".join(lines)

    def export_dot_format(self, policy_id: str, load_policy_func: Callable[[str], dict]) -> str:
        """Export DOT format file content to compile with Graphviz."""
        edges = []
        nodes = []
        visited: Set[str] = set()
        
        def traverse(pid: str) -> None:
            if pid in visited:
                return
            visited.add(pid)
            nodes.append(f'  "{pid}";')
            policy = load_policy_func(pid)
            for parent in policy.get("inherits", []):
                edges.append(f'  "{pid}" -> "{parent}";')
                traverse(parent)
                
        traverse(policy_id)
        dot_lines = ["digraph SentinelGraph {", '  node [shape=box, style=filled, fillcolor=lightblue];']
        dot_lines.extend(nodes)
        dot_lines.extend(edges)
        dot_lines.append("}")
        return "\n".join(dot_lines)

    def export_cytoscape_format(self, policy_id: str, load_policy_func: Callable[[str], dict]) -> dict:
        """Export Cytoscape JSON elements format."""
        nodes = []
        edges = []
        visited: Set[str] = set()
        
        def traverse(pid: str) -> None:
            if pid in visited:
                return
            visited.add(pid)
            nodes.append({"data": {"id": pid, "label": pid}})
            policy = load_policy_func(pid)
            for parent in policy.get("inherits", []):
                edges.append({
                    "data": {
                        "id": f"{pid}-{parent}",
                        "source": pid,
                        "target": parent
                    }
                })
                traverse(parent)
                
        traverse(policy_id)
        return {"elements": {"nodes": nodes, "edges": edges}}
