# Unit Tests for Keycloak Client policy validation plugin
import pytest
from sentinel_iac_engine.plugins.keycloak_client import KeycloakClientPolicyPlugin

def test_keycloak_client_properties():
    plugin = KeycloakClientPolicyPlugin()
    assert plugin.plugin_name == "keycloak_client"
    assert plugin.get_scientific_constants()["default_access_token_lifespan_sec"] == 300.0

def test_keycloak_client_validate_redirect():
    plugin = KeycloakClientPolicyPlugin()
    assert plugin.validate_redirect_uri("https://my-app.com/oauth/callback") is True
    assert plugin.validate_redirect_uri("*") is True
    assert plugin.validate_redirect_uri("invalid_uri") is False

def test_keycloak_client_compliance_clean():
    plugin = KeycloakClientPolicyPlugin()
    context = {
        "clients": [
            {
                "clientId": "web_portal",
                "enabled": True,
                "redirectUris": ["https://portal.company.com/callback"],
                "directAccessGrantsEnabled": False,
                "publicClient": False,
                "consentRequired": True
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_keycloak_client_compliance_wildcard_redirect():
    plugin = KeycloakClientPolicyPlugin()
    context = {
        "clients": [
            {
                "clientId": "unsecure_app",
                "enabled": True,
                "redirectUris": ["*"],
                "directAccessGrantsEnabled": False,
                "publicClient": True,
                "consentRequired": True
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 45.0
    assert "wildcard redirect URI" in res["findings"][0]

def test_keycloak_client_compliance_password_flow():
    plugin = KeycloakClientPolicyPlugin()
    context = {
        "clients": [
            {
                "clientId": "legacy_app",
                "enabled": True,
                "redirectUris": ["https://legacy.company.com/callback"],
                "directAccessGrantsEnabled": True,
                "publicClient": False,
                "consentRequired": False
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 30.0
    assert "Direct Access Grants" in res["findings"][0]
