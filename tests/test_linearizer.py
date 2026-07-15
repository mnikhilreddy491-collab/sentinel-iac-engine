# Comprehensive Unit Tests for C3 inheritance linearizer
import json
import pytest
from sentinel_iac_engine.core.exceptions import CycleError
from sentinel_iac_engine.core.linearizer import get_mro, check_policy_cycles
from sentinel_iac_engine.core.reconciler import PolicyReconciler

def test_mro_linearization_simple(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    mro = reconciler.get_mro("leaf_service")
    assert "leaf_service" in mro
    assert "middle_app" in mro
    assert "base_security" in mro
    assert mro.index("leaf_service") < mro.index("middle_app")
    assert mro.index("middle_app") < mro.index("base_security")

def test_mro_resolves_correct_order(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    mro = reconciler.get_mro("middle_app")
    assert mro == ["middle_app", "base_security"]

def test_linearizer_direct_exceptions():
    def dummy_load(pid):
        raise FileNotFoundError("not found")
    with pytest.raises(Exception):
        get_mro(dummy_load, "invalid_id")

def test_check_policy_cycles_throws(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    with pytest.raises(CycleError) as exc_info:
        reconciler.reconcile("cycle_a")
    assert "Cycle detected" in str(exc_info.value)

def test_check_policy_cycles_throws_opposite(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    with pytest.raises(CycleError):
        check_policy_cycles(reconciler._load_policy, "cycle_b")

def test_complex_diamond_inheritance(tmp_path):
    # Diamond: A -> B, C -> D
    policies = {
        "D": {"inherits": []},
        "C": {"inherits": ["D"]},
        "B": {"inherits": ["D"]},
        "A": {"inherits": ["B", "C"]}
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    mro = reconciler.get_mro("A")
    assert mro == ["A", "B", "C", "D"]

def test_complex_linearization_error(tmp_path):
    # Setup standard unsortable C3 hierarchy (e.g. conflicting orders)
    policies = {
        "C": {"inherits": ["B"]},
        "B": {"inherits": ["C"]},
        "A": {"inherits": ["B", "C"]}
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    with pytest.raises(CycleError):
        reconciler.get_mro("A")

def test_deep_linear_inheritance(tmp_path):
    # Setup a very deep linear inheritance chain: P9 -> P8 -> ... -> P0
    policies = {}
    for i in range(15):
        inherits = [f"P{i-1}"] if i > 0 else []
        policies[f"P{i}"] = {"inherits": inherits}
        
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    mro = reconciler.get_mro("P14")
    expected = [f"P{i}" for i in reversed(range(15))]
    assert mro == expected

def test_circular_dependency_various_sizes(tmp_path):
    # Self cycle: A -> A
    policies_1 = {
        "A": {"inherits": ["A"]}
    }
    # Triple cycle: A -> B -> C -> A
    policies_3 = {
        "A": {"inherits": ["B"]},
        "B": {"inherits": ["C"]},
        "C": {"inherits": ["A"]}
    }
    # Long cycle: P4 -> P3 -> P2 -> P1 -> P0 -> P4
    policies_long = {
        "P4": {"inherits": ["P3"]},
        "P3": {"inherits": ["P2"]},
        "P2": {"inherits": ["P1"]},
        "P1": {"inherits": ["P0"]},
        "P0": {"inherits": ["P4"]}
    }
    
    # Test Self Cycle
    for name, data in policies_1.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
    reconciler_1 = PolicyReconciler(str(tmp_path))
    with pytest.raises(CycleError):
        reconciler_1.get_mro("A")
        
    # Test Triple Cycle
    for name, data in policies_3.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
    reconciler_3 = PolicyReconciler(str(tmp_path))
    with pytest.raises(CycleError):
        reconciler_3.get_mro("A")
        
    # Test Long Cycle
    for name, data in policies_long.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
    reconciler_long = PolicyReconciler(str(tmp_path))
    with pytest.raises(CycleError):
        reconciler_long.get_mro("P4")

def test_conflicting_order_resolution(tmp_path):
    # Conflicting order: B must precede C in some paths, but C must precede B in others.
    # Policy X: inherits B, C
    # Policy Y: inherits C, B -> order conflict for X & Y combined
    # Policy Z: inherits X, Y
    policies = {
        "B": {"inherits": []},
        "C": {"inherits": []},
        "X": {"inherits": ["B", "C"]},
        "Y": {"inherits": ["C", "B"]},
        "Z": {"inherits": ["X", "Y"]}
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    with pytest.raises(CycleError):
        reconciler.get_mro("Z")

def test_mro_caching_and_cache_integrity(tmp_path):
    # Create simple structure and make sure cache returns correctly
    policies = {
        "Base": {"inherits": [], "secrets": {"k": "v"}},
        "App": {"inherits": ["Base"], "secrets": {"k2": "v2"}}
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    mro1 = reconciler.get_mro("App")
    mro2 = reconciler.get_mro("App")
    assert mro1 is mro2 or mro1 == mro2
    
    # Modify files directly on disk, verify cache keeps old values unless cleared or fresh load
    with open(tmp_path / "App.json", "w", encoding="utf-8") as f:
        json.dump({"inherits": []}, f)
    
    # Since reconciler caches policy load dicts, it will still use cached one
    assert reconciler.get_mro("App") == ["App", "Base"]
    
    # Create new reconciler instance, verify it picks up the changes
    reconciler_new = PolicyReconciler(str(tmp_path))
    assert reconciler_new.get_mro("App") == ["App"]

def test_complex_tree_resolution(tmp_path):
    # Tree representation:
    # Root
    #  |-- L1_A
    #  |    |-- L2_A
    #  |    |    |-- Leaf
    #  |    |-- L2_B
    #  |         |-- Leaf
    #  |-- L1_B
    #       |-- L2_C
    #            |-- Leaf
    policies = {
        "Root": {"inherits": []},
        "L1_A": {"inherits": ["Root"]},
        "L1_B": {"inherits": ["Root"]},
        "L2_A": {"inherits": ["L1_A"]},
        "L2_B": {"inherits": ["L1_A"]},
        "L2_C": {"inherits": ["L1_B"]},
        "Leaf": {"inherits": ["L2_A", "L2_B", "L2_C"]}
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    mro = reconciler.get_mro("Leaf")
    
    # Check hierarchy levels
    assert mro[0] == "Leaf"
    assert mro[-1] == "Root"
    
    # Verify local precedence is preserved
    assert mro.index("L2_A") < mro.index("L2_B")
    assert mro.index("L2_B") < mro.index("L2_C")
    assert mro.index("L2_A") < mro.index("L1_A")
    assert mro.index("L2_C") < mro.index("L1_B")

def test_linearizer_extra_long_linear_hierarchy():
    # Chain of 30 policies
    def load_func(pid):
        idx = int(pid.replace("P", ""))
        return {"inherits": [f"P{idx-1}"] if idx > 0 else []}
    mro = get_mro(load_func, "P29")
    assert len(mro) == 30
    assert mro[0] == "P29"
    assert mro[-1] == "P0"

def test_linearizer_extra_large_diamond_chains():
    # Diamond chain: A -> B,C -> D -> E,F -> G
    policies = {
        "A": {"inherits": ["B", "C"]},
        "B": {"inherits": ["D"]},
        "C": {"inherits": ["D"]},
        "D": {"inherits": ["E", "F"]},
        "E": {"inherits": ["G"]},
        "F": {"inherits": ["G"]},
        "G": {"inherits": []}
    }
    def load_func(pid):
        return policies[pid]
    mro = get_mro(load_func, "A")
    assert mro == ["A", "B", "C", "D", "E", "F", "G"]

def test_linearizer_extra_multi_root_siblings():
    # A inherits B, C, D, E, F
    policies = {
        "A": {"inherits": ["B", "C", "D", "E", "F"]},
        "B": {"inherits": []},
        "C": {"inherits": []},
        "D": {"inherits": []},
        "E": {"inherits": []},
        "F": {"inherits": []}
    }
    mro = get_mro(lambda p: policies[p], "A")
    assert mro == ["A", "B", "C", "D", "E", "F"]

def test_linearizer_extra_redundant_declarations():
    # A inherits B, C; B inherits C. This is valid C3
    policies = {
        "A": {"inherits": ["B", "C"]},
        "B": {"inherits": ["C"]},
        "C": {"inherits": []}
    }
    mro = get_mro(lambda p: policies[p], "A")
    assert mro == ["A", "B", "C"]

def test_linearizer_custom_tie_breaker(tmp_path):
    # Tie-breaker scenario:
    # P inherits X, Y.
    # X inherits Z.
    # Y inherits R.
    # Merge lists at step 2 are: [[Z], [Y, R], [Y]].
    # Valid candidates at this step are: Z and Y (since neither is in the tail of any list).
    # Standard C3 MRO would choose Z (head of first list).
    # But Aegis resolves ties lexicographically: min(Z, Y) = Y.
    # So Y is chosen before Z.
    policies = {
        "Z": {"inherits": []},
        "R": {"inherits": []},
        "X": {"inherits": ["Z"]},
        "Y": {"inherits": ["R"]},
        "P": {"inherits": ["X", "Y"]}
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    mro = reconciler.get_mro("P")
    # Sentinel should choose Y before Z due to the lexicographical tie-breaker
    assert mro.index("Y") < mro.index("Z")
