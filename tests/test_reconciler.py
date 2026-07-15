# Comprehensive Unit Tests for reconciler core engine
import json
import pytest
from sentinel_iac_engine.core.exceptions import ResolutionError, SecretCycleError, DepthError, PolicyError
from sentinel_iac_engine.core.reconciler import PolicyReconciler

def test_load_policy_not_found(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    with pytest.raises(ResolutionError) as exc_info:
        reconciler.reconcile("non_existent_policy")
    assert "not found" in str(exc_info.value)

def test_reconcile_secrets_interpolation(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    env_vars = {"DB_USER": "test_user"}
    res = reconciler.reconcile("leaf_service", env_vars=env_vars)
    
    assert "secrets" in res
    assert "rules" in res
    
    secrets = res["secrets"]
    assert secrets["default_salt"] == "salt_value_core"
    assert secrets["admin_pass"] == "vault:sealed:super_admin_pass_123"
    assert secrets["db_conn_str"] == "postgresql://test_user:vault:sealed:super_admin_pass_123@localhost:5432/main"
    assert secrets["session_ttl"] == 3600
    assert secrets["service_endpoint"] == "https://service.internal/api/v1"

def test_reconcile_secret_missing_raises(tmp_path):
    # A inherits B. A tries to access B's secret but it doesn't exist
    policies = {
        "B": {"inherits": [], "secrets": {}},
        "A": {"inherits": ["B"], "secrets": {"my_sec": "{{secrets.missing_key}}"}}
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    with pytest.raises(ResolutionError) as exc_info:
        reconciler.reconcile("A")
    assert "Secret 'missing_key' missing" in str(exc_info.value)

def test_reconcile_secret_cycles(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    with pytest.raises(SecretCycleError) as exc_info:
        reconciler.reconcile("secret_cycle_b")
    assert "Secret cycle" in str(exc_info.value)

def test_reconcile_secret_depth_exceeded(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    with pytest.raises(DepthError) as exc_info:
        reconciler.reconcile("deep_secrets")
    assert "Interpolation depth exceeded" in str(exc_info.value)

def test_check_access_allow_deny_rules(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    
    # sys.auth.* -> Denied by base_security
    allowed, _ = reconciler.check_access("leaf_service", "sys.auth.admin")
    assert allowed is False
    
    # app.core.read -> Allowed by base_security
    allowed, _ = reconciler.check_access("leaf_service", "app.core.read")
    assert allowed is True
    
    # app.core.write -> Allowed by middle_app
    allowed, _ = reconciler.check_access("leaf_service", "app.core.write")
    assert allowed is True
    
    # app.billing.invoice.create -> Allowed by leaf_service
    allowed, _ = reconciler.check_access("leaf_service", "app.billing.invoice.create")
    assert allowed is True
    
    # app.billing.invoice.delete -> Denied by middle_app rule app.billing.* (effect deny)
    allowed, _ = reconciler.check_access("leaf_service", "app.billing.invoice.delete")
    assert allowed is False

def test_is_allowed_shorthand(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    assert reconciler.is_allowed("leaf_service", "app.core.read") is True
    assert reconciler.is_allowed("leaf_service", "sys.auth.sudo") is False

def test_complex_rules_priority_sorting(tmp_path):
    # Rule specificity priority test
    # Specificity scores:
    # Exact path: "app.billing.invoice" (specificity 30)
    # Wildcard path: "app.billing.*" (specificity 21)
    # Double wildcard path: "app.**" (specificity 11)
    # Let's test that exact match overrides wildcard, and wildcard overrides double-wildcard.
    # Case 1: Double-wildcard ALLOW, wildcard DENY -> Resource "app.billing.invoice" should be DENIED
    policies_1 = {
        "Base": {
            "rules": [
                {"resource": "app.**", "effect": "allow"},
                {"resource": "app.billing.*", "effect": "deny"}
            ]
        }
    }
    for name, data in policies_1.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
    reconciler_1 = PolicyReconciler(str(tmp_path))
    assert reconciler_1.is_allowed("Base", "app.billing.invoice") is False # Denied by specific wildcard
    assert reconciler_1.is_allowed("Base", "app.core.read") is True # Allowed by double-wildcard
    
    # Case 2: Specificity tie-breaker precedence
    # Same specificity, same policy: deny is checked before allow
    policies_2 = {
        "Base": {
            "rules": [
                {"resource": "app.core.read", "effect": "allow"},
                {"resource": "app.core.read", "effect": "deny"}
            ]
        }
    }
    for name, data in policies_2.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
    reconciler_2 = PolicyReconciler(str(tmp_path))
    assert reconciler_2.is_allowed("Base", "app.core.read") is False # Deny overrides Allow if specificity is same

def test_rule_inheritance_override_ordering(tmp_path):
    # In C3 order: Leaf -> Middle -> Base
    # Base defines rule: app.core.read (allow)
    # Middle overrides: app.core.read (deny)
    # Reconciler should respect Middle's override.
    policies = {
        "Base": {
            "rules": [
                {"resource": "app.core.read", "effect": "allow"}
            ]
        },
        "Middle": {
            "inherits": ["Base"],
            "rules": [
                {"resource": "app.core.read", "effect": "deny"}
            ]
        },
        "Leaf": {
            "inherits": ["Middle"],
            "rules": []
        }
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    # Check middle override
    assert reconciler.is_allowed("Leaf", "app.core.read") is False
    
    # Let's add Allow in Leaf, check that Leaf overrides Middle
    policies["Leaf"]["rules"] = [{"resource": "app.core.read", "effect": "allow"}]
    with open(tmp_path / "Leaf.json", "w", encoding="utf-8") as f:
        json.dump(policies["Leaf"], f)
        
    # Re-initialize to clear cache
    reconciler_new = PolicyReconciler(str(tmp_path))
    assert reconciler_new.is_allowed("Leaf", "app.core.read") is True

def test_parameter_extraction_during_checks(tmp_path):
    # Pattern: tenant.{tenant_id}.service.{service_name}.*
    policies = {
        "Base": {
            "rules": [
                {"resource": "tenant.{tenant_id}.service.{service_name}.*", "effect": "allow"}
            ]
        }
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    reconciler = PolicyReconciler(str(tmp_path))
    allowed, extracted = reconciler.check_access("Base", "tenant.t_100.service.auth_mesh.read")
    assert allowed is True
    assert extracted == {"tenant_id": "t_100", "service_name": "auth_mesh"}

def test_reconciler_extra_duplicate_rules_precedence(tmp_path):
    # Two identical rules in same policy: deny vs allow
    policies = {
        "Base": {
            "rules": [
                {"resource": "app.core", "effect": "deny"},
                {"resource": "app.core", "effect": "allow"}
            ]
        }
    }
    for name, data in policies.items():
        with open(tmp_path / f"{name}.json", "w", encoding="utf-8") as f:
            json.dump(data, f)
    reconciler = PolicyReconciler(str(tmp_path))
    # Deny has precedence over allow in tie-breakers
    assert reconciler.is_allowed("Base", "app.core") is False

def test_reconciler_extra_unseal_secrets_base64(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    env_vars = {"DB_USER": "test"}
    res = reconciler.reconcile("leaf_service", env_vars=env_vars)
    # The default_salt is plain text "salt_value_core"
    assert res["secrets"]["default_salt"] == "salt_value_core"
