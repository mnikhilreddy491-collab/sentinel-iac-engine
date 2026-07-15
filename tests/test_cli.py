# Integration tests for Click CLI controls
import os
import json
import pytest
from click.testing import CliRunner
from sentinel_iac_engine.cli import main

def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "reconcile" in result.output
    assert "check" in result.output
    assert "audit" in result.output
    assert "visualize" in result.output

def test_cli_reconcile_success(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "reconcile", "leaf_service", "-e", "DB_USER=runner_user"])
    assert result.exit_code == 0
    assert "Successfully reconciled policy" in result.output
    
    # Extract JSON block
    lines = result.output.split("\n")
    json_lines = []
    start_json = False
    for l in lines:
        if l.strip().startswith("{"):
            start_json = True
        if start_json:
            json_lines.append(l)
            
    data = json.loads("\n".join(json_lines))
    assert data["secrets"]["db_conn_str"].startswith("postgresql://runner_user:")

def test_cli_reconcile_decrypt(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "reconcile", "leaf_service", "-e", "DB_USER=test", "--decrypt"])
    assert result.exit_code == 0
    assert "super_admin_pass_123" in result.output

def test_cli_reconcile_missing_env_vars_raises(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "reconcile", "leaf_service"])
    # Should exit with error due to missing env DB_USER in middle_app
    assert result.exit_code == 1
    assert "Reconciliation Error" in result.output

def test_cli_reconcile_invalid_env_format(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "reconcile", "leaf_service", "-e", "INVALID_FORMAT"])
    assert result.exit_code == 2
    assert "must be in KEY=VAL format" in result.output

def test_cli_check_access_allowed(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "check", "leaf_service", "app.core.read"])
    assert result.exit_code == 0
    assert "ACCESS ALLOWED" in result.output

def test_cli_check_access_denied(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "check", "leaf_service", "sys.auth.sudo"])
    assert result.exit_code == 2
    assert "ACCESS DENIED" in result.output

def test_cli_audit_compliance_success(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "audit", "leaf_service"])
    assert result.exit_code == 0
    assert "Audit completed successfully" in result.output

def test_cli_audit_compliance_plugin_filter_success(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "audit", "leaf_service", "-p", "aws_iam"])
    assert result.exit_code == 0
    assert "Plugin 'aws_iam': COMPLIANT" in result.output
    assert "k8s_rbac" not in result.output

def test_cli_audit_non_compliant_exits_three(tmp_path):
    policy = {
        "inherits": [],
        "postgres_db": {
            "host": "localhost",
            "port": 5432,
            "user": "postgres",
            "sslmode": "disable"
        }
    }
    with open(tmp_path / "test_policy.json", "w", encoding="utf-8") as f:
        json.dump(policy, f)
        
    runner = CliRunner()
    result = runner.invoke(main, ["-d", str(tmp_path), "audit", "test_policy", "-p", "postgres_db"])
    assert result.exit_code == 3
    assert "NON-COMPLIANT" in result.output
    assert "Postgres database configured on default port 5432" in result.output

def test_cli_visualize_ascii(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "visualize", "leaf_service"])
    assert result.exit_code == 0
    assert "MRO Inheritance Tree for 'leaf_service'" in result.output
    assert "└── base_security" in result.output

def test_cli_visualize_dot(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "visualize", "leaf_service", "--dot"])
    assert result.exit_code == 0
    assert "digraph SentinelGraph {" in result.output
    assert '"leaf_service" -> "middle_app";' in result.output

def test_cli_missing_policies_directory():
    runner = CliRunner()
    result = runner.invoke(main, ["-d", "non_existent_directory_xyz", "reconcile", "leaf"])
    assert result.exit_code == 2
    assert "Directory 'non_existent_directory_xyz' does not exist" in result.output

def test_cli_invalid_command_option(mock_policies_dir):
    runner = CliRunner()
    result = runner.invoke(main, ["-d", mock_policies_dir, "invalid_subcommand"])
    assert result.exit_code == 2
    assert "No such command" in result.output
