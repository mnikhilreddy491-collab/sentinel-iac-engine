import pytest
from sentinel_iac_engine.core.resource_graph import ResourceGraph
from sentinel_iac_engine.core.graph_auditor import GraphAuditor

def test_graph_auditor_database_open_public():
    g = ResourceGraph()
    g.add_node("db-1", "aws_db_instance", {})
    g.add_node("sg-1", "aws_security_group", {"ingress_rules": [{"cidr_blocks": ["0.0.0.0/0"]}]})
    g.add_edge("sg-1", "db-1") # sg associated with db-1
    
    auditor = GraphAuditor()
    findings = auditor.audit_graph(g)
    assert len(findings) == 1
    assert "public ingress access" in findings[0]
