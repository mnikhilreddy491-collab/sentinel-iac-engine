# Comprehensive Unit Tests for ComplianceAnalytics scoring engine
import pytest
from sentinel_iac_engine.core.analytics import ComplianceAnalytics

def test_compute_policy_density():
    analytics = ComplianceAnalytics()
    
    # Case 1: normal density (3 rules / 2 secrets = 1.5)
    policy1 = {
        "secrets": {"k1": "v1", "k2": "v2"},
        "rules": [{"res": "a"}, {"res": "b"}, {"res": "c"}]
    }
    assert analytics.compute_policy_density(policy1) == 1.5
    
    # Case 2: zero secrets (should return rules count as float)
    policy_no_sec = {
        "secrets": {},
        "rules": [{"res": "a"}, {"res": "b"}]
    }
    assert analytics.compute_policy_density(policy_no_sec) == 2.0
    
    # Case 3: zero rules, zero secrets (should return 0.0)
    policy_empty = {
        "secrets": {},
        "rules": []
    }
    assert analytics.compute_policy_density(policy_empty) == 0.0

def test_analyze_risk_factors_low():
    analytics = ComplianceAnalytics()
    policy = {
        "rules": [
            {"resource": "app.core.read", "effect": "allow"},
            {"resource": "app.core.write", "effect": "deny"}
        ]
    }
    res = analytics.analyze_risk_factors(policy)
    assert res["risk_score"] == 5.0
    assert res["risk_level"] == "low"
    assert len(res["findings"]) == 0

def test_analyze_risk_factors_medium():
    analytics = ComplianceAnalytics()
    policy = {
        "rules": [
            {"resource": "app.admin.read", "effect": "allow"}
        ]
    }
    res = analytics.analyze_risk_factors(policy)
    # admin in resource -> risk score = 25.0 (medium boundary starts at 25)
    assert res["risk_score"] == 25.0
    assert res["risk_level"] == "medium"
    assert "Overly permissive resource policy" in res["findings"][0]

def test_analyze_risk_factors_high():
    analytics = ComplianceAnalytics()
    policy = {
        "rules": [
            {"resource": "*", "effect": "allow"},
            {"resource": "app.admin.write", "effect": "allow"}
        ]
    }
    res = analytics.analyze_risk_factors(policy)
    # * -> 25, admin -> 25. Total: 50.0 (high boundary starts at 50)
    assert res["risk_score"] == 50.0
    assert res["risk_level"] == "high"
    assert len(res["findings"]) == 2

def test_analyze_risk_factors_critical():
    analytics = ComplianceAnalytics()
    policy = {
        "rules": [
            {"resource": "*", "effect": "allow"},
            {"resource": "**", "effect": "allow"},
            {"resource": "app.admin.write", "effect": "allow"}
        ]
    }
    res = analytics.analyze_risk_factors(policy)
    # * -> 25, ** -> 25, admin -> 25. Total: 75.0 (critical starts at 75)
    assert res["risk_score"] == 75.0
    assert res["risk_level"] == "critical"
    assert len(res["findings"]) == 3

def test_analyze_risk_factors_wildcard_deny_decreases_score():
    analytics = ComplianceAnalytics()
    policy = {
        "rules": [
            {"resource": "app.admin.write", "effect": "allow"},
            {"resource": "sys.*", "effect": "deny"}
        ]
    }
    res = analytics.analyze_risk_factors(policy)
    # allow admin -> 25. deny wildcard sys.* -> -2. Total: 23
    assert res["risk_score"] == 23.0
    assert res["risk_level"] == "low"

def test_analyze_risk_score_boundaries():
    analytics = ComplianceAnalytics()
    
    # Check lower bounds (never negative)
    policy_deny_only = {
        "rules": [{"resource": "*", "effect": "deny"}]
    }
    res_low = analytics.analyze_risk_factors(policy_deny_only)
    assert res_low["risk_score"] == 0.0
    
    # Check upper bounds (never above 100)
    policy_excessive = {
        "rules": [{"resource": "*", "effect": "allow"} for _ in range(10)]
    }
    res_high = analytics.analyze_risk_factors(policy_excessive)
    assert res_high["risk_score"] == 100.0

def test_analytics_extra_density_various_ranges():
    analytics = ComplianceAnalytics()
    # 10 rules, 2 secrets = 5.0 density
    policy = {
        "secrets": {"a": "1", "b": "2"},
        "rules": [{"resource": "r"} for _ in range(10)]
    }
    assert analytics.compute_policy_density(policy) == 5.0

def test_analytics_extra_threat_matrix():
    analytics = ComplianceAnalytics()
    # 5 wildcard allows = score 100 maxed (critical)
    policy = {
        "rules": [{"resource": "*", "effect": "allow"} for _ in range(5)]
    }
    res = analytics.analyze_risk_factors(policy)
    assert res["risk_score"] == 100.0
    assert res["risk_level"] == "critical"
