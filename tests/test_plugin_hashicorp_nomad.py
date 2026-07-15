# Unit Tests for HashiCorp Nomad Job policy validation plugin
import pytest
from sentinel_iac_engine.plugins.hashicorp_nomad import NomadJobPolicyPlugin

def test_nomad_job_properties():
    plugin = NomadJobPolicyPlugin()
    assert plugin.plugin_name == "hashicorp_nomad"
    assert plugin.get_scientific_constants()["default_nomad_port"] == 4646.0

def test_nomad_job_validate_driver():
    plugin = NomadJobPolicyPlugin()
    assert plugin.validate_driver_name("docker") is True
    assert plugin.validate_driver_name("raw_exec") is True
    assert plugin.validate_driver_name("invalid_driver") is False

def test_nomad_job_compliance_clean():
    plugin = NomadJobPolicyPlugin()
    context = {
        "job": {
            "name": "safe-job",
            "group": [
                {
                    "name": "app-group",
                    "task": [
                        {
                            "name": "web-server",
                            "driver": "docker",
                            "config": {"network_mode": "bridge"},
                            "vault": {"policies": ["web-policy"]}
                        }
                    ]
                }
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_nomad_job_compliance_raw_exec():
    plugin = NomadJobPolicyPlugin()
    context = {
        "job": {
            "name": "unsafe-job",
            "group": [
                {
                    "name": "app-group",
                    "task": [
                        {
                            "name": "shell-runner",
                            "driver": "raw_exec"
                        }
                    ]
                }
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 50.0
    assert "Uses raw execution driver" in res["findings"][0]

def test_nomad_job_compliance_host_namespace():
    plugin = NomadJobPolicyPlugin()
    context = {
        "job": {
            "name": "host-sharing-job",
            "group": [
                {
                    "name": "app-group",
                    "task": [
                        {
                            "name": "proxy",
                            "driver": "docker",
                            "config": {"network_mode": "host", "privileged": True}
                        }
                    ]
                }
            ]
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Host network (35) + Privileged (40) = 75
    assert res["risk_score"] == 75.0
    assert res["severity"] == "critical"
