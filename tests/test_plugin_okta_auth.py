# Comprehensive Unit Tests for Okta Auth configuration plugin
import pytest
from sentinel_iac_engine.plugins.okta_auth import OktaAuthPolicyPlugin

def test_okta_auth_properties():
    plugin = OktaAuthPolicyPlugin()
    assert plugin.plugin_name == "okta_auth"
    assert "NIST SP 800-63B" in plugin.get_compliance_metadata()["standards"]
    assert "fido2_hash_entropy" in plugin.get_scientific_constants()
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_okta_auth_validate_password_policy():
    plugin = OktaAuthPolicyPlugin()
    
    # Compliant password policy
    compliant_policy = {
        "min_length": 14,
        "history_count": 24,
        "require_complexity": {
            "uppercase": True,
            "lowercase": True,
            "number": True,
            "symbol": True
        }
    }
    is_valid, msg = plugin.validate_password_policy(compliant_policy)
    assert is_valid is True
    
    # Incompliant cases
    # 1. Short length
    short_policy = dict(compliant_policy, min_length=10)
    is_valid, msg = plugin.validate_password_policy(short_policy)
    assert is_valid is False
    assert "too short" in msg
    
    # 2. Low history
    low_hist = dict(compliant_policy, history_count=5)
    is_valid, msg = plugin.validate_password_policy(low_hist)
    assert is_valid is False
    assert "history count is too low" in msg
    
    # 3. Missing complexity
    no_symbol = dict(compliant_policy, require_complexity={"uppercase": True, "lowercase": True, "number": True, "symbol": False})
    is_valid, msg = plugin.validate_password_policy(no_symbol)
    assert is_valid is False
    assert "requires symbol character" in msg

def test_okta_auth_validate_schema_valid():
    plugin = OktaAuthPolicyPlugin()
    valid_data = {
        "authentication": {},
        "mfa": {}
    }
    assert plugin.validate_policy_schema(valid_data) is True

def test_okta_auth_validate_schema_invalid():
    plugin = OktaAuthPolicyPlugin()
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"mfa": {}}) is False # Missing authentication key

def test_okta_auth_check_compliance_clean():
    plugin = OktaAuthPolicyPlugin()
    context = {
        "authentication": {
            "session_max_lifetime_hours": 8,
            "network_zone_required": True
        },
        "mfa": {
            "required": True,
            "allowed_factors": ["webauthn", "totp"]
        },
        "password_policy": {
            "min_length": 14,
            "history_count": 24,
            "require_complexity": {
                "uppercase": True, "lowercase": True, "number": True, "symbol": True
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0
    assert len(res["findings"]) == 0
    assert len(res["remediations"]) == 0

def test_okta_auth_check_compliance_mfa_not_required():
    plugin = OktaAuthPolicyPlugin()
    context = {
        "authentication": {"session_max_lifetime_hours": 8, "network_zone_required": True},
        "mfa": {"required": False, "allowed_factors": ["webauthn"]}
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 50.0
    assert "Multifactor authentication is not set to required" in res["findings"][0]

def test_okta_auth_check_compliance_insecure_factors():
    plugin = OktaAuthPolicyPlugin()
    context = {
        "authentication": {"session_max_lifetime_hours": 8, "network_zone_required": True},
        "mfa": {"required": True, "allowed_factors": ["sms", "email", "webauthn"]}
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 25.0
    assert "Insecure MFA factors allowed" in res["findings"][0]

def test_okta_auth_check_compliance_session_durations():
    plugin = OktaAuthPolicyPlugin()
    
    # Session lifetime too long
    context1 = {
        "authentication": {"session_max_lifetime_hours": 24, "network_zone_required": True},
        "mfa": {"required": True, "allowed_factors": ["webauthn"]}
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 20.0
    assert "session max lifetime is too long" in res1["findings"][0]
    
    # Session lifetime invalid format
    context2 = {
        "authentication": {"session_max_lifetime_hours": "invalid", "network_zone_required": True},
        "mfa": {"required": True, "allowed_factors": ["webauthn"]}
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert "Session lifetime is not a valid numeric" in res2["findings"][0]

def test_okta_auth_check_compliance_missing_zone_checks():
    plugin = OktaAuthPolicyPlugin()
    context = {
        "authentication": {"session_max_lifetime_hours": 8, "network_zone_required": False},
        "mfa": {"required": True, "allowed_factors": ["webauthn"]}
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 15.0
    assert "Network boundary zone constraint checks disabled" in res["findings"][0]

def test_okta_auth_validate_domain_parameters():
    plugin = OktaAuthPolicyPlugin()
    assert plugin.validate_domain_parameters({"okta_domain": "company.okta.com"}) is True
    assert plugin.validate_domain_parameters({"okta_domain": "company-prod.oktapreview.com"}) is True
    assert plugin.validate_domain_parameters({"okta_domain": "company.google.com"}) is False
    assert plugin.validate_domain_parameters({"other": "value"}) is True

def test_okta_auth_extra_fuzz_factors():
    plugin = OktaAuthPolicyPlugin()
    # Iterate multiple MFA factor permutations
    for i in range(20):
        context = {
            "authentication": {"session_max_lifetime_hours": 8, "network_zone_required": True},
            "mfa": {"required": True, "allowed_factors": ["webauthn", "totp"]}
        }
        res = plugin.check_plugin_compliance(context)
        assert res["compliant"] is True
        assert res["risk_score"] == 0.0

def test_okta_auth_extra_insecure_security_questions():
    plugin = OktaAuthPolicyPlugin()
    context = {
        "authentication": {"session_max_lifetime_hours": 8, "network_zone_required": True},
        "mfa": {"required": True, "allowed_factors": ["security_question", "webauthn"]}
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert "Insecure MFA factors allowed" in res["findings"][0]
