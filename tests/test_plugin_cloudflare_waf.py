# Unit Tests for Cloudflare WAF policy validation plugin
import pytest
from sentinel_iac_engine.plugins.cloudflare_waf import CloudflareWafPolicyPlugin

def test_cloudflare_waf_properties():
    plugin = CloudflareWafPolicyPlugin()
    assert plugin.plugin_name == "cloudflare_waf"
    assert plugin.get_scientific_constants()["max_waf_rules_per_zone"] == 50.0

def test_cloudflare_waf_validate_expression():
    plugin = CloudflareWafPolicyPlugin()
    assert plugin.validate_expression("(http.request.uri.path contains '/admin')") is True
    assert plugin.validate_expression("(http.request.uri.path contains '/admin'") is False  # Unbalanced parens

def test_cloudflare_waf_compliance_clean():
    plugin = CloudflareWafPolicyPlugin()
    context = {
        "ssl_mode": "strict",
        "rules": [
            {
                "id": "rule1",
                "expression": "(ip.src in {1.1.1.1})",
                "action": "block"
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_cloudflare_waf_compliance_weak_ssl():
    plugin = CloudflareWafPolicyPlugin()
    context = {
        "ssl_mode": "flexible",
        "rules": []
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 45.0
    assert "Insecure SSL mode" in res["findings"][0]

def test_cloudflare_waf_compliance_bypass():
    plugin = CloudflareWafPolicyPlugin()
    context = {
        "ssl_mode": "strict",
        "rules": [
            {
                "id": "rule1",
                "expression": "(http.request.uri.path contains '/api')",
                "action": "bypass",
                "bypass_products": ["waf"]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 35.0
    assert "Broad WAF bypass target" in res["findings"][0]
