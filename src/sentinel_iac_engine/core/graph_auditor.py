# Sentinel Infrastructure Policy Graph Auditor
from typing import List, Dict, Any
from sentinel_iac_engine.core.resource_graph import ResourceGraph

class GraphAuditor:
    def __init__(self) -> None:
        pass

    def audit_graph(self, graph: ResourceGraph) -> List[str]:
        """Perform security posture checks on resources and their dependency relations."""
        findings = []
        
        for node_id, node in graph.nodes.items():
            # Check 1: Insecure database exposes to public subnets/security groups
            if "database" in node.type.lower() or "rds" in node.type.lower() or "db" in node.type.lower():
                # Traverse outgoing and incoming edges for security groups
                for source_id in graph.get_dependents(node_id):
                    source_node = graph.nodes[source_id]
                    if "security_group" in source_node.type.lower() or "sg" in source_node.type.lower():
                        rules = source_node.properties.get("ingress_rules", [])
                        for rule in rules:
                            if "0.0.0.0/0" in rule.get("cidr_blocks", []) or "::/0" in rule.get("cidr_blocks", []):
                                findings.append(
                                    f"Critical vulnerability: Database '{node_id}' is associated with security group '{source_id}' "
                                    f"which allows public ingress access."
                                )

            # Check 2: Public-facing compute instances with privileged roles
            if "instance" in node.type.lower() or "ec2" in node.type.lower():
                is_public = node.properties.get("public_ip", False)
                if is_public:
                    for target_id in graph.get_dependencies(node_id):
                        target_node = graph.nodes[target_id]
                        if "iam_role" in target_node.type.lower() or "role" in target_node.type.lower():
                            policies = target_node.properties.get("attached_policies", [])
                            for policy in policies:
                                if "*" in policy.get("actions", []) and "*" in policy.get("resources", []):
                                    findings.append(
                                        f"High risk: Public-facing instance '{node_id}' is attached to privileged IAM role '{target_id}' "
                                        f"with admin wildcard policy permissions."
                                    )
                                    
        return findings
