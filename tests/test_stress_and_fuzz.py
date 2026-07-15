# Stress, Fuzz, and Concurrency Tests for Policy Graph Kernel
import random
import string
import threading
import json
import os
import pytest
from sentinel_iac_engine.core.exceptions import PolicyError, CycleError, ResolutionError
from sentinel_iac_engine.core.reconciler import PolicyReconciler
from sentinel_iac_engine.core.matcher import (
    split_pattern_by_dot, get_segment_info, match_pattern, compute_specificity
)
from sentinel_iac_engine.core.template import Scope, parse_template, render_nodes
from sentinel_iac_engine.core.linearizer import get_mro

def random_string(length=8):
    """Helper to generate random alpha-numeric strings."""
    letters = string.ascii_letters + string.digits
    return ''.join(random.choice(letters) for _ in range(length))

def generate_random_policy_data(secrets_count=3, rules_count=3, max_inherits=2, existing_policies=None):
    """Generate randomized policy content for fuzzing."""
    inherits = []
    if existing_policies and len(existing_policies) > 0:
        num_inherits = random.randint(0, min(max_inherits, len(existing_policies)))
        inherits = random.sample(existing_policies, num_inherits)
        
    secrets = {}
    for _ in range(secrets_count):
        k = f"sec_{random_string(4)}"
        # Randomly choose plaintext, sealed format, or reference variable
        sec_type = random.choice(["plain", "sealed", "ref"])
        if sec_type == "plain":
            secrets[k] = f"val_{random_string(6)}"
        elif sec_type == "sealed":
            secrets[k] = f"vault:sealed:{random_string(8)}"
        else:
            # Try to reference an env var
            secrets[k] = "endpoint/{{envs.ENV_VAR_MOCK}}"
            
    rules = []
    effects = ["allow", "deny"]
    resource_patterns = [
        "app.core.*", "sys.auth.{tenant}", "tenant.{id}.*", "app.**", 
        "billing.invoice.create", "app.billing.!admin.*"
    ]
    for _ in range(rules_count):
        rules.append({
            "resource": random.choice(resource_patterns),
            "effect": random.choice(effects)
        })
        
    return {
        "inherits": inherits,
        "secrets": secrets,
        "rules": rules
    }

def test_fuzz_random_policy_graphs(tmp_path):
    """Fuzz policy files to verify MRO sorting or cycle exception detection."""
    policies_dir = tmp_path / "fuzz_policies"
    policies_dir.mkdir()
    
    policy_ids = []
    # Build 50 random policy files
    for i in range(50):
        pid = f"Policy_{i}"
        data = generate_random_policy_data(
            secrets_count=random.randint(1, 5),
            rules_count=random.randint(1, 5),
            max_inherits=random.randint(0, 3),
            existing_policies=policy_ids
        )
        # Randomly introduce a cycle manually to check robustness
        if i > 5 and random.random() < 0.15:
            data["inherits"].append(random.choice(policy_ids[:5]))
            
        with open(policies_dir / f"{pid}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
        policy_ids.append(pid)
        
    reconciler = PolicyReconciler(str(policies_dir))
    
    # Try reconciling all generated policies
    success_count = 0
    cycle_count = 0
    for pid in policy_ids:
        try:
            res = reconciler.reconcile(pid, {"ENV_VAR_MOCK": "active_runner"})
            assert "secrets" in res
            assert "rules" in res
            success_count += 1
        except CycleError:
            cycle_count += 1
        except ResolutionError:
            # Variable resolution errors can happen if templates are invalid, which is ok
            pass
            
    # At least some policies should linearize successfully
    assert success_count > 0

def test_matcher_fuzzing():
    """Fuzz match pattern checks against randomized inputs."""
    # Generate random resource vectors
    for _ in range(200):
        pattern_segments = []
        for _ in range(random.randint(1, 5)):
            seg_type = random.choice(["exact", "wildcard", "multi", "extracted", "negated"])
            if seg_type == "exact":
                pattern_segments.append(random_string(4))
            elif seg_type == "wildcard":
                pattern_segments.append("*")
            elif seg_type == "multi":
                pattern_segments.append("**")
            elif seg_type == "extracted":
                pattern_segments.append(f"{{{random_string(3)}}}")
            else:
                pattern_segments.append(f"!{random_string(3)}")
                
        pattern = ".".join(pattern_segments)
        pat_infos = [get_segment_info(s) for s in split_pattern_by_dot(pattern)]
        
        # Test against random matching resources
        resource_segments = [random_string(4) for _ in range(random.randint(1, 6))]
        
        try:
            # We don't assert outcome value since input is random, but verify no exceptions occur
            match_pattern(pat_infos, resource_segments, 0, 0, {})
            compute_specificity(pat_infos)
        except Exception as e:
            pytest.fail(f"Matcher crashed on pattern '{pattern}' with resource {resource_segments}: {str(e)}")

def test_template_fuzzing():
    """Fuzz template rendering boundaries with random strings."""
    scope = Scope()
    env_vars = {"test": "val", "arr": ["a", "b"]}
    
    for _ in range(100):
        # Generate string containing random curly braces
        parts = []
        for _ in range(10):
            parts.append(random.choice(["{{envs.test}}", "{% for x in envs.arr %}{{x}}{% endfor %}", random_string(5)]))
        template_str = "".join(parts)
        
        try:
            nodes = parse_template(template_str)
            render_nodes(nodes, scope, lambda k: "secret", env_vars)
        except (PolicyError, ResolutionError):
            pass # Expected errors due to malformed template structure
        except Exception as e:
            pytest.fail(f"Template engine crashed on input '{template_str}': {str(e)}")

def test_reconciler_concurrency_thread_safety(mock_policies_dir):
    """Run multiple concurrent reconciliation operations in parallel to verify thread safety."""
    reconciler = PolicyReconciler(mock_policies_dir)
    errors = []
    
    def worker_task(worker_id):
        env_vars = {"DB_USER": f"user_{worker_id}"}
        for _ in range(30):
            try:
                res = reconciler.reconcile("leaf_service", env_vars=env_vars)
                # Verify secrets interpolation was unique to thread env
                assert f"user_{worker_id}" in res["secrets"]["db_conn_str"]
            except Exception as e:
                errors.append(e)
                
    threads = []
    for i in range(15):
        t = threading.Thread(target=worker_task, args=(i,))
        threads.append(t)
        t.start()
        
    for t in threads:
        t.join()
        
    assert len(errors) == 0, f"Concurrent execution errors: {errors}"
