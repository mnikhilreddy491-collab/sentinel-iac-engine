# Comprehensive Unit Tests for PostgreSQL Database Security plugin
import pytest
from sentinel_iac_engine.plugins.postgres_db import PostgresDbPolicyPlugin

def test_postgres_db_properties():
    plugin = PostgresDbPolicyPlugin()
    assert plugin.plugin_name == "postgres_db"
    assert "max_port_number" in plugin.get_scientific_constants()
    
    meta = plugin.get_compliance_metadata()
    assert "OWASP Top 10 Database Checklist" in meta["standards"]
    assert "PG-1.1" in meta["control_ids"]
    
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_postgres_db_validate_ssl_mode():
    plugin = PostgresDbPolicyPlugin()
    assert plugin.validate_ssl_mode("verify-full") is True
    assert plugin.validate_ssl_mode("disable") is True
    assert plugin.validate_ssl_mode("require") is True
    assert plugin.validate_ssl_mode("invalid_mode") is False

def test_postgres_db_validate_schema_valid():
    plugin = PostgresDbPolicyPlugin()
    valid_data = {
        "host": "localhost",
        "port": 5432,
        "user": "app_user",
        "sslmode": "require"
    }
    assert plugin.validate_policy_schema(valid_data) is True

def test_postgres_db_validate_schema_invalid():
    plugin = PostgresDbPolicyPlugin()
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"host": "localhost"}) is False # Missing others
    assert plugin.validate_policy_schema({"host": "localhost", "port": 5432, "user": "app"}) is False # Missing sslmode

def test_postgres_db_check_compliance_clean():
    plugin = PostgresDbPolicyPlugin()
    context = {
        "host": "10.0.0.1",
        "port": 5439,
        "user": "read_only_user",
        "sslmode": "verify-full",
        "connect_timeout": 15,
        "enforce_rls": True
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0
    assert len(res["findings"]) == 0
    assert len(res["remediations"]) == 0

def test_postgres_db_check_compliance_insecure_ssl():
    plugin = PostgresDbPolicyPlugin()
    context = {
        "host": "localhost",
        "port": 5439,
        "user": "read_only_user",
        "sslmode": "disable",
        "connect_timeout": 10
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 45.0
    assert "Insecure SSL mode" in res["findings"][0]

def test_postgres_db_check_compliance_superuser_connection():
    plugin = PostgresDbPolicyPlugin()
    context = {
        "host": "localhost",
        "port": 5439,
        "user": "postgres",
        "sslmode": "verify-full",
        "connect_timeout": 10
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 35.0
    assert "superuser account" in res["findings"][0]

def test_postgres_db_check_compliance_ports():
    plugin = PostgresDbPolicyPlugin()
    
    # Default Port
    context1 = {
        "host": "localhost",
        "port": 5432,
        "user": "app_user",
        "sslmode": "verify-full",
        "connect_timeout": 10
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 10.0
    assert "default port 5432" in res1["findings"][0]
    
    # Invalid Ports
    context2 = {
        "host": "localhost",
        "port": 99999,  # Too high
        "user": "app_user",
        "sslmode": "verify-full",
        "connect_timeout": 10
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert "Invalid connection port parameter" in res2["findings"][0]
    
    context3 = {
        "host": "localhost",
        "port": "not_an_int",
        "user": "app_user",
        "sslmode": "verify-full",
        "connect_timeout": 10
    }
    res3 = plugin.check_plugin_compliance(context3)
    assert res3["compliant"] is False
    assert "port is not a valid integer" in res3["findings"][0]

def test_postgres_db_check_compliance_timeouts():
    plugin = PostgresDbPolicyPlugin()
    
    # Timeout too high
    context1 = {
        "host": "localhost",
        "port": 5439,
        "user": "app_user",
        "sslmode": "verify-full",
        "connect_timeout": 90
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert "timeout not set or set to unsafe boundary" in res1["findings"][0]
    
    # Timeout not integer
    context2 = {
        "host": "localhost",
        "port": 5439,
        "user": "app_user",
        "sslmode": "verify-full",
        "connect_timeout": "invalid"
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert "timeout is not a valid integer" in res2["findings"][0]

def test_postgres_db_check_compliance_rls_disabled():
    plugin = PostgresDbPolicyPlugin()
    context = {
        "host": "localhost",
        "port": 5439,
        "user": "app_user",
        "sslmode": "verify-full",
        "connect_timeout": 10,
        "enforce_rls": False
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 25.0
    assert "enforce_rls" in res["findings"][0]

def test_postgres_db_validate_domain_parameters():
    plugin = PostgresDbPolicyPlugin()
    assert plugin.validate_domain_parameters({"host": "192.168.1.1"}) is True
    assert plugin.validate_domain_parameters({"host": "my-database.internal"}) is True
    assert plugin.validate_domain_parameters({"host": "invalid_host_address!!"}) is False
    assert plugin.validate_domain_parameters({"other": "value"}) is True

def test_postgres_db_extra_fuzz_configurations():
    plugin = PostgresDbPolicyPlugin()
    # Generate 30 database parameters permutations
    for i in range(30):
        context = {
            "host": f"10.0.0.{i}",
            "port": 6000 + i,
            "user": f"app_user_{i}",
            "sslmode": "verify-full",
            "connect_timeout": 10,
            "enforce_rls": True
        }
        res = plugin.check_plugin_compliance(context)
        assert res["compliant"] is True
        assert res["risk_score"] == 0.0

def test_postgres_db_extra_unsupported_sslmode():
    plugin = PostgresDbPolicyPlugin()
    context = {
        "host": "localhost",
        "port": 5439,
        "user": "app_user",
        "sslmode": "invalid_ssl_mode",
        "connect_timeout": 10
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert "Invalid sslmode value" in res["findings"][0]
