# Unit Tests for Redis ACLs policy validation plugin
import pytest
from sentinel_iac_engine.plugins.redis_acls import RedisAclsPolicyPlugin

def test_redis_acls_properties():
    plugin = RedisAclsPolicyPlugin()
    assert plugin.plugin_name == "redis_acls"
    assert plugin.get_scientific_constants()["default_db_count"] == 16.0

def test_redis_acls_validate_rule():
    plugin = RedisAclsPolicyPlugin()
    assert plugin.validate_rule_syntax("on ~* +@all") is True
    assert plugin.validate_rule_syntax("password_only") is False

def test_redis_acls_compliance_clean():
    plugin = RedisAclsPolicyPlugin()
    context = {
        "users": [
            {
                "username": "cache_user",
                "rule": "on ~cache:* +@read +@write >secret_pass"
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_redis_acls_compliance_default_insecure():
    plugin = RedisAclsPolicyPlugin()
    context = {
        "users": [
            {
                "username": "default",
                "rule": "on nopass ~* +@all"
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # default passwordless (50) + default allcommands (40) = 90
    assert res["risk_score"] == 90.0
    assert res["severity"] == "critical"
    assert "Default user is passwordless" in res["findings"][0]

def test_redis_acls_compliance_destructive():
    plugin = RedisAclsPolicyPlugin()
    context = {
        "users": [
            {
                "username": "operator",
                "rule": "on +flushall +keys >password"
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 60.0 # 2 destructive commands (30 + 30) = 60
    assert "Dangerous command 'flushall'" in res["findings"][0]
