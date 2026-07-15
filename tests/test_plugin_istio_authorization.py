# Unit Tests for Istio Authorization policy validation plugin
import pytest
from sentinel_iac_engine.plugins.istio_authorization import IstioAuthorizationPolicyPlugin

def test_istio_auth_properties():
    plugin = IstioAuthorizationPolicyPlugin()
    assert plugin.plugin_name == "istio_authorization"
    assert plugin.get_scientific_constants()["default_handshake_timeout_ms"] == 10000.0

def test_istio_auth_validate_namespace():
    plugin = IstioAuthorizationPolicyPlugin()
    assert plugin.validate_namespace_wildcard("istio-system") is True
    assert plugin.validate_namespace_wildcard("*") is True

def test_istio_auth_compliance_clean():
    plugin = IstioAuthorizationPolicyPlugin()
    context = {
        "spec": {
            "action": "ALLOW",
            "rules": [
                {
                    "from": [
                        {
                            "source": {
                                "namespaces": ["frontend"],
                                "principals": ["cluster.local/ns/frontend/sa/frontend-service"]
                            }
                        }
                    ],
                    "to": [
                        {
                            "operation": {
                                "ports": ["8080"],
                                "methods": ["GET"]
                            }
                        }
                    ]
                }
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_istio_auth_compliance_unauthenticated():
    plugin = IstioAuthorizationPolicyPlugin()
    context = {
        "spec": {
            "action": "ALLOW",
            "rules": [
                {
                    "from": []
                }
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 45.0
    assert "ALLOW rule does not specify any source" in res["findings"][0]

def test_istio_auth_compliance_wildcard_ports():
    plugin = IstioAuthorizationPolicyPlugin()
    context = {
        "spec": {
            "action": "ALLOW",
            "rules": [
                {
                    "from": [
                        {
                            "source": {
                                "namespaces": ["frontend"]
                            }
                        }
                    ],
                    "to": [
                        {
                            "operation": {
                                "ports": ["*"]
                            }
                        }
                    ]
                }
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 25.0
    assert "Wildcard or empty ports target allowed" in res["findings"][0]
