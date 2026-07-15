# Unit Tests for Jenkins Pipelines policy validation plugin
import pytest
from sentinel_iac_engine.plugins.jenkins_pipelines import JenkinsPipelinesPolicyPlugin

def test_jenkins_pipelines_properties():
    plugin = JenkinsPipelinesPolicyPlugin()
    assert plugin.plugin_name == "jenkins_pipelines"
    assert plugin.get_scientific_constants()["max_stages_count"] == 30.0

def test_jenkins_pipelines_validate_structure():
    plugin = JenkinsPipelinesPolicyPlugin()
    assert plugin.validate_pipeline_structure("pipeline { agent any; stages { stage('Build') { sh 'make' } } }") is True
    assert plugin.validate_pipeline_structure("echo 'Hello World'") is False

def test_jenkins_pipelines_compliance_clean():
    plugin = JenkinsPipelinesPolicyPlugin()
    context = {
        "pipelines": [
            {
                "name": "safe_pipeline",
                "content": "pipeline { agent any; stages { stage('Build') { sh './build.sh' } } }",
                "sandbox": True
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_jenkins_pipelines_compliance_sandbox_override():
    plugin = JenkinsPipelinesPolicyPlugin()
    context = {
        "pipelines": [
            {
                "name": "insecure_pipeline",
                "content": "pipeline { agent any; stages { stage('Build') { sh './build.sh' } } }",
                "sandbox": False
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 45.0
    assert "security sandbox" in res["findings"][0]

def test_jenkins_pipelines_compliance_injection_and_leak():
    plugin = JenkinsPipelinesPolicyPlugin()
    context = {
        "pipelines": [
            {
                "name": "vulnerable_pipeline",
                "content": "node { sh \"echo ${USER_INPUT}\"; echo \"Logging password: $env.DATABASE_PASSWORD\" }",
                "sandbox": True
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Injection (35) + Leak (30) = 65
    assert res["risk_score"] == 65.0
    assert "Command injection vulnerability" in res["findings"][0]
    assert "Sensitive environment variables" in res["findings"][1]
