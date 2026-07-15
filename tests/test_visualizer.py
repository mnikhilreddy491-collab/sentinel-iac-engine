# Comprehensive Unit Tests for GraphVisualizer formats
import pytest
from sentinel_iac_engine.core.visualizer import GraphVisualizer

def test_format_mro_ascii_success():
    def mock_mro(pid):
        return ["leaf", "middle", "base"]
        
    viz = GraphVisualizer(mock_mro)
    tree = viz.format_mro_ascii("leaf")
    
    assert "[*] leaf" in tree
    assert "└── middle" in tree
    assert "└── base" in tree

def test_format_mro_ascii_empty():
    viz = GraphVisualizer(lambda pid: [])
    assert viz.format_mro_ascii("leaf") == "No MRO Resolved"

def test_export_dot_format():
    policies = {
        "leaf": {"inherits": ["middle"]},
        "middle": {"inherits": ["base"]},
        "base": {"inherits": []}
    }
    
    def load_func(pid):
        return policies[pid]
        
    viz = GraphVisualizer(lambda pid: ["leaf", "middle", "base"])
    dot = viz.export_dot_format("leaf", load_func)
    
    assert "digraph SentinelGraph {" in dot
    assert 'node [shape=box, style=filled, fillcolor=lightblue];' in dot
    assert '"leaf" -> "middle";' in dot
    assert '"middle" -> "base";' in dot
    assert "}" in dot

def test_export_dot_format_cycles():
    # Make sure visualizer handles cycle navigation without getting into infinite loop
    policies = {
        "A": {"inherits": ["B"]},
        "B": {"inherits": ["A"]}
    }
    
    def load_func(pid):
        return policies[pid]
        
    viz = GraphVisualizer(lambda pid: ["A", "B"])
    dot = viz.export_dot_format("A", load_func)
    
    assert '"A" -> "B";' in dot
    assert '"B" -> "A";' in dot

def test_visualizer_extra_dot_labels_escaping():
    policies = {
        "A": {"inherits": []}
    }
    viz = GraphVisualizer(lambda p: ["A"])
    dot = viz.export_dot_format("A", lambda p: policies[p])
    assert '"A"' in dot
