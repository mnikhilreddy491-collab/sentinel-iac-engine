# Comprehensive Unit Tests for GitHub Actions workflow security plugin
import pytest
from sentinel_iac_engine.plugins.github_actions import GithubActionsPolicyPlugin

def test_github_actions_properties():
    plugin = GithubActionsPolicyPlugin()
    assert plugin.plugin_name == "github_actions"
    assert "OpenSSF Scorecard" in plugin.get_compliance_metadata()["standards"]
    assert "default_workflow_timeout_minutes" in plugin.get_scientific_constants()
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_github_actions_validate_action_ref():
    plugin = GithubActionsPolicyPlugin()
    
    # Valid SHA pins
    assert plugin.validate_action_ref("actions/checkout@ac593985615ec2ede58e132d2e21d2b1cbd6127c") == (True, "sha_pinned")
    assert plugin.validate_action_ref("") == (True, "local")
    
    # Invalid or tag pins
    assert plugin.validate_action_ref("actions/checkout@v3") == (False, "tag_or_branch")
    assert plugin.validate_action_ref("actions/checkout") == (False, "unpinned")
    assert plugin.validate_action_ref("actions/checkout@master") == (False, "tag_or_branch")

def test_github_actions_validate_schema_valid():
    plugin = GithubActionsPolicyPlugin()
    valid_data = {
        "on": "push",
        "jobs": {
            "build": {
                "steps": []
            }
        }
    }
    assert plugin.validate_policy_schema(valid_data) is True

def test_github_actions_validate_schema_invalid():
    plugin = GithubActionsPolicyPlugin()
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"on": "push"}) is False # Missing jobs key

def test_github_actions_check_compliance_clean():
    plugin = GithubActionsPolicyPlugin()
    context = {
        "on": ["push", "pull_request"],
        "permissions": {
            "contents": "read"
        },
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "uses": "actions/checkout@ac593985615ec2ede58e132d2e21d2b1cbd6127c" # Pinned by SHA
                    }
                ]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0
    assert len(res["findings"]) == 0
    assert len(res["remediations"]) == 0

def test_github_actions_check_compliance_dangerous_triggers():
    plugin = GithubActionsPolicyPlugin()
    context = {
        "on": {
            "pull_request_target": {},
            "push": {}
        },
        "jobs": {}
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 40.0
    assert "Workflow trigger event 'pull_request_target' is dangerous" in res["findings"][0]

def test_github_actions_check_compliance_permissions():
    plugin = GithubActionsPolicyPlugin()
    
    # Global write-all
    context1 = {
        "permissions": "write-all",
        "jobs": {}
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 45.0
    assert "write-all" in res1["findings"][0]
    
    # Specific write permissions
    context2 = {
        "permissions": {
            "contents": "write",
            "id-token": "write"
        },
        "jobs": {}
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    # 25 + 25 = 50
    assert res2["risk_score"] == 50.0

def test_github_actions_check_compliance_runners():
    plugin = GithubActionsPolicyPlugin()
    context = {
        "jobs": {
            "build": {
                "runs-on": ["self-hosted", "linux"],
                "steps": []
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 20.0
    assert "runs on self-hosted runner" in res["findings"][0]

def test_github_actions_check_compliance_step_rules():
    plugin = GithubActionsPolicyPlugin()
    
    # Unpinned action
    context1 = {
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "steps": [{"uses": "actions/checkout@v3"}]
            }
        }
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 15.0
    assert "uses unpinned action" in res1["findings"][0]
    
    # Script injection hazard
    context2 = {
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "steps": [{"run": "echo 'Triggered by: ${{ github.actor }}'"}]
            }
        }
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert res2["risk_score"] == 30.0
    assert "contains dynamic GitHub contexts in run shell script" in res2["findings"][0]

def test_github_actions_validate_domain_parameters():
    plugin = GithubActionsPolicyPlugin()
    assert plugin.validate_domain_parameters({"repository": "octocat/hello-world"}) is True
    assert plugin.validate_domain_parameters({"repository": "my-org/my_repo-123.test"}) is True
    assert plugin.validate_domain_parameters({"repository": "invalid-repo-name"}) is False
    assert plugin.validate_domain_parameters({"other": "value"}) is True

def test_github_actions_extra_fuzz_workflow():
    plugin = GithubActionsPolicyPlugin()
    jobs = {}
    for i in range(25):
        jobs[f"job-{i}"] = {
            "runs-on": "ubuntu-latest",
            "steps": [
                {"uses": "actions/checkout@ac593985615ec2ede58e132d2e21d2b1cbd6127c"}
            ]
        }
    context = {
        "on": "push",
        "permissions": {"contents": "read"},
        "jobs": jobs
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_github_actions_extra_unpinned_checkout():
    plugin = GithubActionsPolicyPlugin()
    context = {
        "jobs": {
            "build": {
                "steps": [{"uses": "actions/checkout@v2"}]
            }
        }
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert "uses unpinned action" in res["findings"][0]
