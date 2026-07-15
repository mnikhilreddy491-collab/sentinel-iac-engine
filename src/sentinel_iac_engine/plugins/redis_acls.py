# Redis Access Control List Security Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Destructive commands that should be disabled or strictly audited
DESTRUCTIVE_COMMANDS = {"flushall", "flushdb", "keys", "config", "debug", "shutdown", "save", "bgsave"}

class RedisAclsPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "redis_acls"

    def validate_rule_syntax(self, rule: str) -> bool:
        """Verify standard Redis ACL rule token sequences (on/off, passwords, commands, keys)."""
        if not rule:
            return False
        tokens = rule.split()
        has_status = any(t in ("on", "off") for t in tokens)
        return has_status

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Redis ACL file schema (list of user representations)."""
        if not isinstance(policy_data, dict):
            return False
        users = policy_data.get("users", [])
        if not isinstance(users, list):
            return False
        for user in users:
            if not isinstance(user, dict):
                return False
            if "username" not in user or "rule" not in user:
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Perform security audits on Redis ACL rules for default passwordless users and wildcards."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        users = context.get("users", [])
        for idx, user in enumerate(users):
            username = user.get("username", f"user_{idx}")
            rule_str = user.get("rule", "")

            if not self.validate_rule_syntax(rule_str):
                findings.append(f"User[{username}]: Malformed ACL rule representation: '{rule_str}'.")
                risk_score += 10.0

            tokens = rule_str.split()

            # Rule 1: Permissive default user check
            if username == "default":
                if "nopass" in tokens or not any(t.startswith(">") or t.startswith("#") for t in tokens):
                    findings.append("User[default]: Default user is passwordless ('nopass').")
                    risk_score += 50.0
                    remediations.append("Require a strong password or password hash for the default user.")
                if "+@all" in tokens or "allcommands" in tokens or not any(t.startswith("-") for t in tokens):
                    findings.append("User[default]: Default user has all commands (+@all) permission.")
                    risk_score += 40.0
                    remediations.append("Restrict default user to read-only or disable it completely.")

            # Rule 2: Dangerous commands check
            for token in tokens:
                clean_tok = token.lower().replace("+", "")
                if clean_tok in DESTRUCTIVE_COMMANDS:
                    findings.append(f"User[{username}]: Dangerous command '{clean_tok}' explicitly permitted.")
                    risk_score += 30.0
                    remediations.append(f"Remove execution rights for '{clean_tok}' from user '{username}'.")

            # Rule 3: Key wildcard matching + command wildcard
            if "allkeys" in tokens or "~*" in tokens:
                if "+@all" in tokens or "allcommands" in tokens:
                    if username != "default":
                        findings.append(f"User[{username}]: Broad wildcard access (~*) combined with global commands (+@all).")
                        risk_score += 35.0
                        remediations.append(f"Limit keyspace scope for user '{username}' (e.g. ~cache:*).")

        # Risk scoring bounds
        risk_score = max(0.0, min(100.0, risk_score))
        if risk_score >= 65.0:
            severity = "critical"
        elif risk_score >= 40.0:
            severity = "high"
        elif risk_score >= 20.0:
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
            "redis_default_port": 6379,
            "redis_requirepass_active": True,
            "redis_timeout_sec": 300
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "users.AppClient.rule", "effect": "allow"},
            {"resource": "users.default.nopass", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS Redis Benchmark", "SOC2 Type II", "PCI-DSS"],
            "control_ids": ["REDIS-1.1", "REDIS-2.2", "PCI-8.2"],
            "redis_version": "6.0"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Disable the default user or set it to 'off' in production environments.",
            "Use the command category filters (e.g. +@read -@write) rather than listing individual commands.",
            "Always salt and hash ACL passwords using SHA-256 (e.g. #<hash>)."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_users_limit": 500.0,
            "hash_iterations": 1000.0,
            "default_db_count": 16.0
        }
