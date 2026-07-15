# Auth0 Rules and Custom Hooks Security Analyzer
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Regex patterns for finding hardcoded secrets in scripts
SECRET_PATTERNS = [
    r"(?i)api[-_]?key\s*=\s*['\"][a-zA-Z0-9_\-]{16,}['\"]",
    r"(?i)client[-_]?secret\s*=\s*['\"][a-zA-Z0-9_\-]{20,}['\"]",
    r"(?i)password\s*=\s*['\"][^'\"]{6,}['\"]"
]

class Auth0RulesPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "auth0_rules"

    def validate_script_content(self, script: str) -> bool:
        """Ensure standard function declaration exists in Javascript Auth0 Rule."""
        if not script:
            return False
        return "function" in script and "context" in script and "callback" in script

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Auth0 rules schema representation."""
        if not isinstance(policy_data, dict):
            return False
        rules = policy_data.get("rules", [])
        if not isinstance(rules, list):
            return False
        for rule in rules:
            if not isinstance(rule, dict):
                return False
            if "name" not in rule or "script" not in rule:
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit scripts for credentials leaks, CORS wildcards, and redirection targets."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        rules = context.get("rules", [])
        for idx, rule in enumerate(rules):
            name = rule.get("name", f"rule_{idx}")
            script = rule.get("script", "")
            enabled = rule.get("enabled", True)

            if not enabled:
                continue

            if not self.validate_script_content(script):
                findings.append(f"Rule[{name}]: Malformed Auth0 rule function declaration.")
                risk_score += 10.0

            # Rule 1: Hardcoded credentials detection
            for pattern in SECRET_PATTERNS:
                if re.search(pattern, script):
                    findings.append(f"Rule[{name}]: Possible hardcoded secret or API credential detected.")
                    risk_score += 45.0
                    remediations.append(f"Remove hardcoded secrets from '{name}' script. Reference context.secrets instead.")

            # Rule 2: CORS wildcard check
            if "Access-Control-Allow-Origin" in script and "*" in script:
                findings.append(f"Rule[{name}]: Wildcard Access-Control-Allow-Origin header set in authentication response.")
                risk_score += 30.0
                remediations.append("List explicit allowed client origins instead of '*' wildcard.")

            # Rule 3: Redirection target validation
            if "context.redirect" in script:
                if "http://" in script or "redirect_uri" in script:
                    findings.append(f"Rule[{name}]: Open redirect vulnerability potential detected in token endpoint redirection.")
                    risk_score += 25.0
                    remediations.append("Validate redirection URLs against a strict whitelist of HTTPS domains.")

        # Risk scoring bounds
        risk_score = max(0.0, min(100.0, risk_score))
        if risk_score >= 60.0:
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
            "rules_audited": len(rules)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "auth0_tenant_domain": "secure-identity.auth0.com",
            "auth0_mfa_remember_days": 30,
            "auth0_rules_timeout_ms": 5000
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "rules.EnforceMfa", "effect": "allow"},
            {"resource": "rules.WildcardCorsRule", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["OWASP Top 10", "SOC2 Type II", "NIST SP 800-63"],
            "control_ids": ["AUTH0-3.1", "AC-2", "IA-2"],
            "auth0_api_version": "v2"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Store sensitive configurations in context.secrets rather than hardcoding in rule scripts.",
            "Use the 'context.redirect' API for redirect flows, never construct window.location.href redirects.",
            "Always enforce MFA for administrative dashboard roles."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_rule_execution_time_sec": 20.0,
            "max_rules_per_tenant": 100.0,
            "auth0_token_lifetime_sec": 3600.0
        }
