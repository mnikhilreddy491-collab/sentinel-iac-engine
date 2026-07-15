# Cloudflare WAF Configuration Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Secure SSL settings
SECURE_SSL_MODES = {"full", "strict"}

class CloudflareWafPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "cloudflare_waf"

    def validate_ssl_mode(self, mode: str) -> bool:
        """Verify SSL configuration value is valid."""
        return mode.lower() in ("off", "flexible", "full", "strict")

    def validate_expression(self, expression: str) -> bool:
        """Validate simple Cloudflare expression syntax."""
        if not expression:
            return False
        # Ensure balanced parentheses and quotes
        if expression.count("(") != expression.count(")"):
            return False
        if expression.count('"') % 2 != 0 or expression.count("'") % 2 != 0:
            return False
        return True

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Cloudflare WAF configuration structure."""
        if not isinstance(policy_data, dict):
            return False
        rules = policy_data.get("rules", [])
        if not isinstance(rules, list):
            return False
        for rule in rules:
            if not isinstance(rule, dict):
                return False
            if "id" not in rule or "expression" not in rule or "action" not in rule:
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit Cloudflare WAF settings for flexible SSL modes and broad URL exceptions."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        ssl_mode = context.get("ssl_mode", "strict")
        if not self.validate_ssl_mode(ssl_mode):
            findings.append(f"Global: Invalid SSL mode configured: '{ssl_mode}'.")
            risk_score += 15.0

        # Rule 1: Flag weak SSL modes (Flexible or Off)
        if ssl_mode.lower() not in SECURE_SSL_MODES:
            findings.append(f"Global: Insecure SSL mode '{ssl_mode}' active. Traffic to origin is unencrypted.")
            risk_score += 45.0
            remediations.append("Update SSL mode to 'Full' or 'Strict' to encrypt transit back to origin servers.")

        rules = context.get("rules", [])
        for idx, rule in enumerate(rules):
            expr = rule.get("expression", "")
            action = rule.get("action", "block")
            rule_id = rule.get("id", f"rule_{idx}")

            if not self.validate_expression(expr):
                findings.append(f"Rule[{rule_id}]: Malformed filter expression.")
                risk_score += 10.0

            # Rule 2: Insecure bypass actions
            if action == "bypass":
                products = rule.get("bypass_products", [])
                if "waf" in products or "securityLevel" in products or "all" in products:
                    # Check for overly broad conditions
                    if "ip.src" not in expr and "http.request.uri" in expr:
                        findings.append(f"Rule[{rule_id}]: Broad WAF bypass target configured via expression '{expr}'.")
                        risk_score += 35.0
                        remediations.append("Restrict bypass rules to designated safe source IP addresses.")

            # Rule 3: Broad URL path exclusion check
            if "http.request.uri.path matches" in expr or "http.request.uri.path contains" in expr:
                if "/*" in expr or "static" in expr or "/assets/" in expr:
                    if action == "allow" or action == "bypass":
                        findings.append(f"Rule[{rule_id}]: Path exclusion matches static or wildcard folders with allow/bypass action.")
                        risk_score += 20.0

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
            "rules_audited": len(rules)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "cloudflare_zone_id": "00000000000000000000000000000000",
            "cloudflare_api_token_masked": "CF_TOKEN_••••••••",
            "cloudflare_origin_pull_cert_active": True
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "zone.security.ssl_mode", "effect": "allow"},
            {"resource": "zone.rules.bypass_all", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["OWASP Top 10", "CIS Cloudflare Benchmark", "NIST SP 800-44"],
            "control_ids": ["WAF-2.1", "WAF-4.10", "SC-8"],
            "cloudflare_api_version": "v4"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Enable Authenticated Origin Pulls to prevent bypass of Cloudflare controls.",
            "Test expression filter scripts locally before creating WAF rules.",
            "Avoid wildcard path exclusions unless absolutely required by static content distribution."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_waf_rules_per_zone": 50.0,
            "expression_char_limit": 4096.0,
            "default_cache_ttl_sec": 7200.0
        }

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Validate Zone ID is a 32-character hexadecimal string."""
        if "zone_id" in params:
            zone = str(params["zone_id"])
            if not re.match(r"^[a-fA-F0-9]{32}$", zone):
                return False
        return True
