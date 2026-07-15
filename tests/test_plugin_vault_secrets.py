# Comprehensive Unit Tests for HashiCorp Vault capabilities plugin
import pytest
from sentinel_iac_engine.plugins.vault_secrets import VaultSecretsPolicyPlugin

def test_vault_secrets_properties():
    plugin = VaultSecretsPolicyPlugin()
    assert plugin.plugin_name == "vault_secrets"
    assert "PCI-DSS v4.0" in plugin.get_compliance_metadata()["standards"]
    assert "default_lease_decay_rate" in plugin.get_scientific_constants()
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_vault_secrets_validate_capability_list():
    plugin = VaultSecretsPolicyPlugin()
    assert plugin.validate_capability_list(["read", "list"]) is True
    assert plugin.validate_capability_list(["create", "read", "update", "delete", "list", "sudo"]) is True
    assert plugin.validate_capability_list(["invalid_cap"]) is False
    assert plugin.validate_capability_list("not_a_list") is False

def test_vault_secrets_validate_schema_valid():
    plugin = VaultSecretsPolicyPlugin()
    valid_data = {
        "path": {
            "secret/data/foo": {
                "capabilities": ["read"]
            },
            "transit/*": {
                "capabilities": ["create", "read"]
            }
        }
    }
    assert plugin.validate_policy_schema(valid_data) is True

def test_vault_secrets_validate_schema_invalid():
    plugin = VaultSecretsPolicyPlugin()
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"path": "not_a_dict"}) is False
    assert plugin.validate_policy_schema({"path": {"secret/data/foo": "not_a_dict"}}) is False
    assert plugin.validate_policy_schema({"path": {"secret/data/foo": {"caps": ["read"]}}}) is False # Missing capabilities key

def test_vault_secrets_check_compliance_clean():
    plugin = VaultSecretsPolicyPlugin()
    context = {
        "path": {
            "secret/data/app": {
                "capabilities": ["read", "list"]
            },
            "sys/health": {
                "capabilities": ["read"]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0
    assert len(res["findings"]) == 0

def test_vault_secrets_check_compliance_invalid_or_deny():
    plugin = VaultSecretsPolicyPlugin()
    
    # Invalid capability format
    context1 = {
        "path": {"secret/data": {"capabilities": ["read", "unknown_cap"]}}
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert "Invalid capability entry" in res1["findings"][0]
    
    # Deny mixed with other capabilities
    context2 = {
        "path": {"secret/data": {"capabilities": ["read", "deny"]}}
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert "Deny capability combined with other permissions" in res2["findings"][0]

def test_vault_secrets_check_compliance_sudo():
    plugin = VaultSecretsPolicyPlugin()
    context = {
        "path": {
            "secret/data/app": {
                "capabilities": ["sudo", "read"]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 45.0
    assert "permits dangerous 'sudo' capability" in res["findings"][0]

def test_vault_secrets_check_compliance_root_wildcard():
    plugin = VaultSecretsPolicyPlugin()
    context = {
        "path": {
            "sys/*": {
                "capabilities": ["write", "sudo"]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Sudo (45) + Root wildcard write/delete/sudo (50) = 95
    assert res["risk_score"] == 95.0
    assert res["severity"] == "critical"

def test_vault_secrets_check_compliance_token_create_and_sensitive_paths():
    plugin = VaultSecretsPolicyPlugin()
    context = {
        "path": {
            "auth/token/create": {
                "capabilities": ["create", "update"]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 35.0
    assert "grants administrative capabilities to sensitive path" in res["findings"][0]

def test_vault_secrets_check_compliance_transit_delete():
    plugin = VaultSecretsPolicyPlugin()
    context = {
        "path": {
            "transit/keys/app_key": {
                "capabilities": ["read", "delete"]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 25.0
    assert "Cryptographic key management path" in res["findings"][0]

def test_vault_secrets_validate_domain_parameters():
    plugin = VaultSecretsPolicyPlugin()
    assert plugin.validate_domain_parameters({"max_ttl": "24h"}) is True
    assert plugin.validate_domain_parameters({"max_ttl": "60m"}) is True
    assert plugin.validate_domain_parameters({"max_ttl": "invalid_ttl"}) is False
    assert plugin.validate_domain_parameters({"max_ttl": "300"}) is False # Missing unit

def test_vault_secrets_extra_fuzz_paths():
    plugin = VaultSecretsPolicyPlugin()
    paths = {}
    for i in range(40):
        paths[f"secret/data/app-{i}"] = {
            "capabilities": ["read", "list"]
        }
    res = plugin.check_plugin_compliance({"path": paths})
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_vault_secrets_extra_transit_key_creation():
    plugin = VaultSecretsPolicyPlugin()
    context = {
        "path": {
            "transit/keys/*": {
                "capabilities": ["create", "update", "delete"]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert "Transit" in res["findings"][0] or "write" in res["findings"][0] or "delete" in res["findings"][0]
