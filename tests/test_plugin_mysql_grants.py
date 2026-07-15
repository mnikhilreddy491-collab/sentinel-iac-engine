# Unit Tests for MySQL Grants policy validation plugin
import pytest
from sentinel_iac_engine.plugins.mysql_grants import MySqlGrantsPolicyPlugin

def test_mysql_grants_properties():
    plugin = MySqlGrantsPolicyPlugin()
    assert plugin.plugin_name == "mysql_grants"
    assert plugin.get_scientific_constants()["max_failed_login_attempts"] == 5.0

def test_mysql_grants_validate_host():
    plugin = MySqlGrantsPolicyPlugin()
    assert plugin.validate_user_host("%") is True
    assert plugin.validate_user_host("192.168.1.%") is True
    assert plugin.validate_user_host("localhost") is True
    assert plugin.validate_user_host("invalid host") is False

def test_mysql_grants_compliance_clean():
    plugin = MySqlGrantsPolicyPlugin()
    context = {
        "users": [
            {
                "user": "app_user",
                "host": "10.0.0.5",
                "grants": ["GRANT SELECT, INSERT ON db.* TO 'app_user'@'10.0.0.5'"]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_mysql_grants_compliance_wildcard_host():
    plugin = MySqlGrantsPolicyPlugin()
    context = {
        "users": [
            {
                "user": "app_user",
                "host": "%",
                "grants": ["GRANT SELECT ON db.* TO 'app_user'@'%'"]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 25.0
    assert "Broad wildcard host" in res["findings"][0]

def test_mysql_grants_compliance_grant_and_super():
    plugin = MySqlGrantsPolicyPlugin()
    context = {
        "users": [
            {
                "user": "developer",
                "host": "localhost",
                "grants": ["GRANT ALL PRIVILEGES ON *.* TO 'developer'@'localhost' WITH GRANT OPTION"]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Super user privileges (30) + Grant Option (40) = 70
    assert res["risk_score"] == 70.0
    assert res["severity"] == "critical"
    assert "Privilege delegation capabilities" in res["findings"][0]
