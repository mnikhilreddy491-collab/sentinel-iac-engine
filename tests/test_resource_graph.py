import pytest
from sentinel_iac_engine.core.resource_graph import ResourceGraph

def test_resource_graph_edges():
    g = ResourceGraph()
    g.add_node("subnet-1", "aws_subnet", {})
    g.add_node("instance-1", "aws_instance", {"public_ip": True})
    g.add_edge("instance-1", "subnet-1")
    
    assert g.get_dependencies("instance-1") == ["subnet-1"]
    assert g.get_dependents("subnet-1") == ["instance-1"]
    assert g.find_path("instance-1", "subnet-1") == ["instance-1", "subnet-1"]
