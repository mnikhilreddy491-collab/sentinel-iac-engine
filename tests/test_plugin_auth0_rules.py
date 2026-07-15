# Unit Tests for Auth0 Rules policy validation plugin
import pytest
from sentinel_iac_engine.plugins.auth0_rules import Auth0RulesPolicyPlugin

def test_auth0_rules_properties():
    plugin = Auth0RulesPolicyPlugin()
    assert plugin.plugin_name == "auth0_rules"
    assert plugin.get_scientific_constants()["auth0_token_lifetime_sec"] == 3600.0

def test_auth0_rules_validate_script():
    plugin = Auth0RulesPolicyPlugin()
    assert plugin.validate_script_content("function (user, context, callback) { callback(null, user, context); }") is True
    assert plugin.validate_script_content("some junk script") is False

def test_auth0_rules_compliance_clean():
    plugin = Auth0RulesPolicyPlugin()
    context = {
        "rules": [
            {
                "name": "safe_rule",
                "script": "function (user, context, callback) { const key = context.secrets.KEY; callback(null, user, context); }",
                "enabled": True
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_auth0_rules_compliance_leaks_and_cors():
    plugin = Auth0RulesPolicyPlugin()
    context = {
        "rules": [
            {
                "name": "bad_rule",
                "script": "function (user, context, callback) { const apiKey = 'AIzaSyA123456789'; res.headers['Access-Control-Allow-Origin'] = '*'; callback(null, user, context); }",
                "enabled": True
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Secret leak (45) + CORS wildcard (30) = 75
    assert res["risk_score"] == 75.0
    assert res["severity"] == "critical"
    assert "Possible hardcoded secret" in res["findings"][0]
    assert "Wildcard Access-Control-Allow-Origin" in res["findings"][1]
