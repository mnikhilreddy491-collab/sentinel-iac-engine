# Unit Tests for Azure RBAC policy validation plugin
import pytest
from sentinel_iac_engine.plugins.azure_rbac import AzureRbacPolicyPlugin

def test_azure_rbac_properties():
    plugin = AzureRbacPolicyPlugin()
    assert plugin.plugin_name == "azure_rbac"
    assert plugin.get_scientific_constants()["max_assignable_scopes"] == 20.0
    assert "CIS Azure Foundations Benchmark" in plugin.get_compliance_metadata()["frameworks"]

def test_azure_rbac_validate_action():
    plugin = AzureRbacPolicyPlugin()
    assert plugin.validate_action_name("Microsoft.Compute/virtualMachines/write") is True
    assert plugin.validate_action_name("Microsoft.Authorization/*/Write") is True
    assert plugin.validate_action_name("invalidaction") is False

def test_azure_rbac_validate_scope():
    plugin = AzureRbacPolicyPlugin()
    assert plugin.validate_scope("/subscriptions/12345678-1234-1234-1234-123456789012") is True
    assert plugin.validate_scope("/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups/TestRG") is True
    assert plugin.validate_scope("/invalid/scope") is False

def test_azure_rbac_compliance_clean():
    plugin = AzureRbacPolicyPlugin()
    context = {
        "properties": {
            "permissions": [
                {
                    "actions": ["Microsoft.Support/supportTickets/read"],
                    "notActions": []
                }
            ],
            "assignableScopes": [
                "/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups/MyRG"
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_azure_rbac_compliance_dangerous():
    plugin = AzureRbacPolicyPlugin()
    context = {
        "properties": {
            "permissions": [
                {
                    "actions": ["Microsoft.Authorization/roleAssignments/write"],
                    "notActions": []
                }
            ],
            "assignableScopes": ["/"]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Dangerous Action (40) + Broad Scope (20) = 60
    assert res["risk_score"] == 60.0
    assert res["severity"] == "critical"
