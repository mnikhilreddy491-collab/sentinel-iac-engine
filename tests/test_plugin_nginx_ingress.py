# Comprehensive Unit Tests for NGINX Ingress annotations plugin
import pytest
from sentinel_iac_engine.plugins.nginx_ingress import NginxIngressPolicyPlugin

def test_nginx_ingress_properties():
    plugin = NginxIngressPolicyPlugin()
    assert plugin.plugin_name == "nginx_ingress"
    assert "default_proxy_connect_timeout_seconds" in plugin.get_scientific_constants()
    
    meta = plugin.get_compliance_metadata()
    assert "CIS Kubernetes Ingress Benchmark" in meta["frameworks"]
    assert "ING-2.1" in meta["control_ids"]
    
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_nginx_ingress_validate_body_size():
    plugin = NginxIngressPolicyPlugin()
    
    # Valid sizes
    assert plugin.validate_body_size("10m") == (True, 10)
    assert plugin.validate_body_size("500k") == (True, 0) # 500k is 0MB
    assert plugin.validate_body_size("0") == (True, 0)
    assert plugin.validate_body_size("20971520") == (True, 20) # 20MB in bytes
    
    # Invalid sizes
    assert plugin.validate_body_size("invalid_size") == (False, -1)
    assert plugin.validate_body_size("10g") == (False, -1) # g is not supported

def test_nginx_ingress_validate_schema_valid():
    plugin = NginxIngressPolicyPlugin()
    valid_data = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true"
            }
        }
    }
    assert plugin.validate_policy_schema(valid_data) is True

def test_nginx_ingress_validate_schema_invalid():
    plugin = NginxIngressPolicyPlugin()
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"metadata": "not_a_dict"}) is False
    assert plugin.validate_policy_schema({"metadata": {}}) is False # Missing annotations key

def test_nginx_ingress_check_compliance_clean():
    plugin = NginxIngressPolicyPlugin()
    context = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/proxy-body-size": "5m",
                "nginx.ingress.kubernetes.io/enable-cors": "false"
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0
    assert len(res["findings"]) == 0
    assert len(res["remediations"]) == 0

def test_nginx_ingress_check_compliance_ssl_disabled():
    plugin = NginxIngressPolicyPlugin()
    context = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "false"
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 35.0
    assert "SSL Redirect annotation is disabled" in res["findings"][0]

def test_nginx_ingress_check_compliance_large_body():
    plugin = NginxIngressPolicyPlugin()
    
    # Body limit > 50MB
    context1 = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/proxy-body-size": "100m"
            }
        }
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 25.0
    assert "Body size limit is set high" in res1["findings"][0]
    
    # Disabled body limit (0)
    context2 = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/proxy-body-size": "0"
            }
        }
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert res2["risk_score"] == 30.0
    assert "Body size limit check disabled" in res2["findings"][0]

def test_nginx_ingress_check_compliance_cors_origin():
    plugin = NginxIngressPolicyPlugin()
    
    # CORS wildcard origin
    context1 = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/enable-cors": "true",
                "nginx.ingress.kubernetes.io/cors-allow-origin": "*"
            }
        }
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 30.0
    assert "CORS enabled with wildcard origin" in res1["findings"][0]
    
    # CORS enabled but no origin specified
    context2 = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/enable-cors": "true"
            }
        }
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert "CORS enabled but no allowed origins defined" in res2["findings"][0]

def test_nginx_ingress_check_compliance_whitelist_sensitive():
    plugin = NginxIngressPolicyPlugin()
    context = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/whitelist-source-range": "0.0.0.0/0"
            }
        },
        "spec": {
            "rules": [
                {
                    "http": {
                        "paths": [
                            {"path": "/admin/settings"},
                            {"path": "/public/images"}
                        ]
                    }
                }
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 30.0
    assert "Sensitive URL path '/admin/settings' exposed to open whitelist" in res["findings"][0]

def test_nginx_ingress_check_compliance_snippets():
    plugin = NginxIngressPolicyPlugin()
    context = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/configuration-snippet": "proxy_set_header X-Snippet-Injected true;"
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 20.0
    assert "Custom configuration snippet annotation" in res["findings"][0]

def test_nginx_ingress_validate_domain_parameters():
    plugin = NginxIngressPolicyPlugin()
    assert plugin.validate_domain_parameters({"annotation_key": "nginx.ingress.kubernetes.io/auth-url"}) is True
    assert plugin.validate_domain_parameters({"annotation_key": "nginx.org/client-body-buffer-size"}) is True
    assert plugin.validate_domain_parameters({"annotation_key": "invalid_key_@@"}) is False

def test_nginx_ingress_extra_fuzz_annotations():
    plugin = NginxIngressPolicyPlugin()
    annotations = {
        "nginx.ingress.kubernetes.io/ssl-redirect": "true",
        "nginx.ingress.kubernetes.io/proxy-body-size": "8m"
    }
    for i in range(30):
        annotations[f"custom-annotation-{i}"] = f"value-{i}"
    context = {
        "metadata": {
            "annotations": annotations
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_nginx_ingress_extra_whitelist_non_sensitive():
    plugin = NginxIngressPolicyPlugin()
    context = {
        "metadata": {
            "annotations": {
                "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                "nginx.ingress.kubernetes.io/whitelist-source-range": "0.0.0.0/0"
            }
        },
        "spec": {
            "rules": [
                {
                    "http": {
                        "paths": [
                            {"path": "/public/images"} # Non-sensitive is fine
                        ]
                    }
                }
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    # The path /public/images is not sensitive, so compliant is True
    assert res["compliant"] is True
