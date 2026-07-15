import pytest
from sentinel_iac_engine.plugins.aws_kms_rotation import AwsKmsRotationPlugin

def test_aws_kms_rotation_compliance():
    plugin = AwsKmsRotationPlugin()
    
    ctx = {
        "keys": [
            {
                "key_id": "key-1",
                "enabled": True,
                "key_rotation_enabled": True,
                "key_manager": "CUSTOMER"
            },
            {
                "key_id": "key-2",
                "enabled": True,
                "key_rotation_enabled": False,
                "key_manager": "CUSTOMER"
            },
            {
                "key_id": "key-aws",
                "enabled": True,
                "key_rotation_enabled": False,
                "key_manager": "AWS"
            }
        ]
    }
    res = plugin.check_plugin_compliance(ctx)
    assert res["compliant"] is False
    assert len(res["findings"]) == 1
    assert "key-2" in res["findings"][0]
    assert "key-aws" not in res["findings"][0]
