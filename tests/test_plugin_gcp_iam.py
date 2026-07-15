# Unit Tests for GCP IAM policy validation plugin
import pytest
from sentinel_iac_engine.plugins.gcp_iam import GcpIamPolicyPlugin

def test_gcp_iam_plugin_properties():
    plugin = GcpIamPolicyPlugin()
    assert plugin.plugin_name == "gcp_iam"
    constants = plugin.get_scientific_constants()
    assert "max_custom_roles_per_project" in constants
    assert constants["default_key_expiry_sec"] == 7776000.0

    meta = plugin.get_compliance_metadata()
    assert "CIS GCP Foundations Benchmark" in meta["frameworks"]
    assert "GCP-1.1" in meta["control_ids"]
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_gcp_iam_validate_role_format():
    plugin = GcpIamPolicyPlugin()
    assert plugin.validate_role_format("roles/owner") is True
    assert plugin.validate_role_format("projects/my-project/roles/customRole") is True
    assert plugin.validate_role_format("invalid_role") is False
    assert plugin.validate_role_format("*") is True

def test_gcp_iam_validate_member_format():
    plugin = GcpIamPolicyPlugin()
    assert plugin.validate_member_format("user:admin@company.com") is True
    assert plugin.validate_member_format("serviceAccount:sa@project.iam.gserviceaccount.com") is True
    assert plugin.validate_member_format("allUsers") is True
    assert plugin.validate_member_format("invalid_member") is False
    assert plugin.validate_member_format("user:no_email") is False

def test_gcp_iam_validate_schema():
    plugin = GcpIamPolicyPlugin()
    valid_data = {
        "bindings": [
            {
                "role": "roles/viewer",
                "members": ["user:bob@example.com"]
            }
        ]
    }
    assert plugin.validate_policy_schema(valid_data) is True
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"bindings": "not_a_list"}) is False

def test_gcp_iam_check_compliance_clean():
    plugin = GcpIamPolicyPlugin()
    context = {
        "bindings": [
            {
                "role": "roles/compute.viewer",
                "members": ["user:alice@example.com"]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_gcp_iam_check_compliance_primitive():
    plugin = GcpIamPolicyPlugin()
    context = {
        "bindings": [
            {
                "role": "roles/owner",
                "members": ["user:alice@example.com"]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 25.0
    assert "Primitive role" in res["findings"][0]

def test_gcp_iam_check_compliance_public():
    plugin = GcpIamPolicyPlugin()
    context = {
        "bindings": [
            {
                "role": "roles/storage.objectViewer",
                "members": ["allUsers"]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 50.0
    assert "Public access" in res["findings"][0]
