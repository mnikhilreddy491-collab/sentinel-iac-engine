# MySQL User Grants and Security Policy Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Dangerous global privileges in MySQL
DANGEROUS_GLOBAL_PRIVS = {"super", "shutdown", "reload", "process", "file", "grant option"}

class MySqlGrantsPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "mysql_grants"

    def validate_user_host(self, host: str) -> bool:
        """Validate MySQL host specification format (IP, subnet, hostname, wildcards)."""
        if host in ("%", "localhost"):
            return True
        # Match standard IP or domain
        return bool(re.match(r"^[a-zA-Z0-9.%_-]+$", host))

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify MySQL grants schema representation."""
        if not isinstance(policy_data, dict):
            return False
        users = policy_data.get("users", [])
        if not isinstance(users, list):
            return False
        for user in users:
            if not isinstance(user, dict):
                return False
            if "user" not in user or "host" not in user or "grants" not in user:
                return False
            if not isinstance(user["grants"], list):
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit MySQL grants for broad host access, super privileges, and grant options."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        users = context.get("users", [])
        for idx, u in enumerate(users):
            user_name = u.get("user", "")
            host = u.get("host", "%")
            grants = u.get("grants", [])

            if not self.validate_user_host(host):
                findings.append(f"User[{user_name}]: Invalid host format '{host}' defined.")
                risk_score += 10.0

            # Rule 1: Host wildcard checker
            if host == "%":
                findings.append(f"User[{user_name}]: Broad wildcard host '%' configured (accessible from any IP).")
                risk_score += 25.0
                remediations.append(f"Restrict host pattern for user '{user_name}' to localized IP address range.")

            for g in grants:
                g_lower = g.lower()

                # Rule 2: Grant option checking
                if "with grant option" in g_lower or "grant option" in g_lower:
                    findings.append(f"User[{user_name}]: Privilege delegation capabilities ('GRANT OPTION') enabled.")
                    risk_score += 40.0
                    remediations.append(f"Revoke 'WITH GRANT OPTION' from user '{user_name}'.")

                # Rule 3: Dangerous administrative rights
                if "all privileges" in g_lower:
                    if user_name.lower() not in ("root", "admin"):
                        findings.append(f"User[{user_name}]: Global administrative privilege 'ALL PRIVILEGES' granted.")
                        risk_score += 30.0
                        remediations.append(f"Remove 'ALL PRIVILEGES' from user '{user_name}'.")
                else:
                    for priv in DANGEROUS_GLOBAL_PRIVS:
                        if priv in g_lower:
                            if user_name.lower() not in ("root", "admin"):
                                findings.append(f"User[{user_name}]: Administrative privilege '{priv}' granted on database resources.")
                                risk_score += 30.0
                                remediations.append(f"Remove global administrative capability '{priv}' from user '{user_name}'.")

        # Risk scoring bounds
        risk_score = max(0.0, min(100.0, risk_score))
        if risk_score >= 60.0:
            severity = "critical"
        elif risk_score >= 40.0:
            severity = "high"
        elif risk_score >= 15.0:
            severity = "medium"

        return {
            "compliant": len(findings) == 0,
            "findings": findings,
            "remediations": remediations,
            "risk_score": risk_score,
            "severity": severity,
            "users_audited": len(users)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "mysql_default_port": 3306,
            "mysql_max_connections": 151,
            "mysql_password_require_secure_transport": True
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "users.RootUser.grants", "effect": "allow"},
            {"resource": "users.*.grant_option", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS MySQL Benchmark", "SOC2 Type II", "NIST SP 800-53"],
            "control_ids": ["MYSQL-1.1", "MYSQL-5.6", "AC-6"],
            "mysql_major_version": "8.0"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Never bind MySQL users to host '%' unless utilizing enterprise SSH tunnels.",
            "Periodically run FLUSH PRIVILEGES after modifying user tables.",
            "Verify the 'validate_password' plugin is enabled and active."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_users_limit": 2000.0,
            "default_lock_time_days": 3.0,
            "max_failed_login_attempts": 5.0
        }
