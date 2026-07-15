# Unit Tests for Docker Security compliance plugin
import pytest
from sentinel_iac_engine.plugins.docker_security import DockerSecurityPolicyPlugin

def test_docker_security_properties():
    plugin = DockerSecurityPolicyPlugin()
    assert plugin.plugin_name == "docker_security"
    assert plugin.get_scientific_constants()["max_volume_count"] == 10.0

def test_docker_security_validate_volume():
    plugin = DockerSecurityPolicyPlugin()
    assert plugin.validate_volume_format("/var/run/docker.sock:/var/run/docker.sock") is True
    assert plugin.validate_volume_format("relative_path") is False

def test_docker_security_compliance_clean():
    plugin = DockerSecurityPolicyPlugin()
    context = {
        "services": {
            "web": {
                "privileged": False,
                "user": "1000:1000",
                "volumes": ["/app/data:/app/data"],
                "security_opt": ["seccomp=custom_profile.json"]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_docker_security_compliance_privileged_and_sock():
    plugin = DockerSecurityPolicyPlugin()
    context = {
        "services": {
            "compromised_node": {
                "privileged": True,
                "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Privileged (45) + Docker sock (40) + Root execution by default (15) = 100 maxed
    assert res["risk_score"] == 100.0
    assert res["severity"] == "critical"
    assert len(res["findings"]) >= 3
