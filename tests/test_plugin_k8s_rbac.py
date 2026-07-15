# Comprehensive Unit Tests for Kubernetes RBAC policy validation plugin
import pytest
from sentinel_iac_engine.plugins.k8s_rbac import K8sRbacPolicyPlugin

def test_k8s_rbac_plugin_properties():
    plugin = K8sRbacPolicyPlugin()
    assert plugin.plugin_name == "k8s_rbac"
    assert "rbac_namespace_limit" in plugin.get_scientific_constants()
    
    meta = plugin.get_compliance_metadata()
    assert "CIS Kubernetes Benchmark" in meta["frameworks"]
    assert "K8S-5.1.1" in meta["control_ids"]
    
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_k8s_rbac_validate_api_group():
    plugin = K8sRbacPolicyPlugin()
    assert plugin.validate_api_group("") is True
    assert plugin.validate_api_group("apps") is True
    assert plugin.validate_api_group("rbac.authorization.k8s.io") is True
    assert plugin.validate_api_group("mycompany.com") is True
    
    # Invalid groups
    assert plugin.validate_api_group("invalid_group_@#$") is False
    assert plugin.validate_api_group("apps/v1") is False

def test_k8s_rbac_validate_schema_valid():
    plugin = K8sRbacPolicyPlugin()
    valid_role = {
        "kind": "Role",
        "rules": [
            {
                "verbs": ["get", "list"],
                "resources": ["pods"],
                "apiGroups": [""]
            }
        ]
    }
    valid_cluster_role = {
        "kind": "ClusterRole",
        "rules": [
            {
                "verbs": ["watch"],
                "resources": ["services"],
                "apiGroups": [""]
            }
        ]
    }
    assert plugin.validate_policy_schema(valid_role) is True
    assert plugin.validate_policy_schema(valid_cluster_role) is True

def test_k8s_rbac_validate_schema_invalid():
    plugin = K8sRbacPolicyPlugin()
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"rules": "not_a_list"}) is False
    assert plugin.validate_policy_schema({"kind": "Deployment", "rules": []}) is False
    assert plugin.validate_policy_schema({"kind": "Role", "rules": [{"verbs": "not_a_list"}]}) is False

def test_k8s_rbac_check_compliance_clean():
    plugin = K8sRbacPolicyPlugin()
    context = {
        "kind": "Role",
        "rules": [
            {
                "verbs": ["get", "list", "watch"],
                "resources": ["pods", "services"],
                "apiGroups": [""]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0
    assert len(res["findings"]) == 0

def test_k8s_rbac_check_compliance_wildcards():
    plugin = K8sRbacPolicyPlugin()
    
    # Wildcard Verb
    context_verb = {
        "kind": "Role",
        "rules": [{"verbs": ["*"], "resources": ["pods"], "apiGroups": [""]}]
    }
    res1 = plugin.check_plugin_compliance(context_verb)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 35.0
    assert "Wildcard verb '*'" in res1["findings"][0]
    
    # Wildcard Resource
    context_resource = {
        "kind": "Role",
        "rules": [{"verbs": ["get"], "resources": ["*"], "apiGroups": [""]}]
    }
    res2 = plugin.check_plugin_compliance(context_resource)
    assert res2["compliant"] is False
    assert res2["risk_score"] == 30.0
    assert "Wildcard resource '*'" in res2["findings"][0]

def test_k8s_rbac_check_compliance_dangerous_verbs():
    plugin = K8sRbacPolicyPlugin()
    context = {
        "kind": "Role",
        "rules": [
            {
                "verbs": ["bind", "impersonate"],
                "resources": ["roles", "users"],
                "apiGroups": ["rbac.authorization.k8s.io", ""]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 45.0
    assert "Dangerous RBAC privilege verbs" in res["findings"][0]

def test_k8s_rbac_check_compliance_secrets_access():
    plugin = K8sRbacPolicyPlugin()
    context = {
        "kind": "Role",
        "rules": [
            {
                "verbs": ["list", "watch"],
                "resources": ["secrets"],
                "apiGroups": [""]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 25.0
    assert "secrets permitted" in res["findings"][0]

def test_k8s_rbac_check_compliance_exec_capabilities():
    plugin = K8sRbacPolicyPlugin()
    context = {
        "kind": "Role",
        "rules": [
            {
                "verbs": ["create"],
                "resources": ["pods/exec"],
                "apiGroups": [""]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 35.0
    assert "Execution capability inside nodes or pods" in res["findings"][0]

def test_k8s_rbac_check_compliance_cluster_role_elevates_risk():
    plugin = K8sRbacPolicyPlugin()
    context = {
        "kind": "ClusterRole",
        "rules": [
            {
                "verbs": ["get"],
                "resources": ["secrets"],
                "apiGroups": [""]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Secret read (25) + ClusterRole elevation (15) = 40
    assert res["risk_score"] == 40.0
    assert "ClusterRole applied" in res["findings"][1]

def test_k8s_rbac_validate_domain_parameters():
    plugin = K8sRbacPolicyPlugin()
    assert plugin.validate_domain_parameters({"namespace": "kube-system"}) is True
    assert plugin.validate_domain_parameters({"namespace": "my-app-prod"}) is True
    assert plugin.validate_domain_parameters({"namespace": "INVALID_NS_@#"}) is False
    assert plugin.validate_domain_parameters({"namespace": "too-long-" * 10}) is False

def test_k8s_rbac_extra_fuzz_compliance_rules():
    plugin = K8sRbacPolicyPlugin()
    rules = []
    for i in range(30):
        rules.append({
            "verbs": ["get"],
            "resources": [f"customresources-{i}"],
            "apiGroups": ["stable.example.com"]
        })
    res = plugin.check_plugin_compliance({"kind": "Role", "rules": rules})
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_k8s_rbac_extra_impersonate_system_groups():
    plugin = K8sRbacPolicyPlugin()
    context = {
        "kind": "ClusterRole",
        "rules": [
            {
                "verbs": ["impersonate"],
                "resources": ["groups"],
                "apiGroups": [""]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert "Dangerous RBAC privilege verbs allowed" in res["findings"][0]

def test_k8s_rbac_extra_namespace_naming_regex():
    plugin = K8sRbacPolicyPlugin()
    assert plugin.validate_domain_parameters({"namespace": "default"}) is True
    assert plugin.validate_domain_parameters({"namespace": "app-prod-12"}) is True
    assert plugin.validate_domain_parameters({"namespace": "-invalid"}) is False
