import pytest
from sentinel_iac_engine.plugins.terraform_security import TerraformSecurityPlugin

def test_terraform_security_compliance():
    plugin = TerraformSecurityPlugin()
    
    ctx = {
        "security_groups": [
            {
                "name": "web_sg",
                "rules": [
                    {"port": 80, "cidr_blocks": ["0.0.0.0/0"]},
                    {"port": 443, "cidr_blocks": ["0.0.0.0/0"]}
                ]
            },
            {
                "name": "db_sg",
                "rules": [
                    {"port": 5432, "cidr_blocks": ["0.0.0.0/0"]},
                    {"port": "*", "cidr_blocks": ["0.0.0.0/0"]}
                ]
            }
        ]
    }
    res = plugin.check_plugin_compliance(ctx)
    assert res["compliant"] is False
    assert len(res["findings"]) == 2
    assert "db_sg" in res["findings"][0]
