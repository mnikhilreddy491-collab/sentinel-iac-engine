import pytest
from sentinel_iac_engine.plugins.snowflake_policies import SnowflakePoliciesPlugin

def test_snowflake_policies_compliance():
    plugin = SnowflakePoliciesPlugin()
    
    # Compliant config
    ctx_compliant = {
        "tables": [
            {
                "name": "USERS",
                "owner_role": "SYSADMIN",
                "columns": [
                    {"name": "ID", "tag": "NONE"},
                    {"name": "EMAIL", "tag": "PII", "masking_policy": "MASK_EMAIL"}
                ]
            }
        ]
    }
    res = plugin.check_plugin_compliance(ctx_compliant)
    assert res["compliant"] is True
    assert len(res["findings"]) == 0
    
    # Non-compliant configs
    ctx_non_compliant = {
        "tables": [
            {
                "name": "SENSITIVE_DATA",
                "owner_role": "ACCOUNTADMIN",
                "columns": [
                    {"name": "SSN", "tag": "SSN"}
                ]
            }
        ]
    }
    res = plugin.check_plugin_compliance(ctx_non_compliant)
    assert res["compliant"] is False
    assert len(res["findings"]) == 2
    assert "owned by superuser role" in res["findings"][0]
    assert "has no masking policy applied" in res["findings"][1]
