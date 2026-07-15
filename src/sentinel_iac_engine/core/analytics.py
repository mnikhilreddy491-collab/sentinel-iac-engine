# Compliance & Policy Risk Analytics engine
from typing import Dict, Any, List

class ComplianceAnalytics:
    def __init__(self) -> None:
        pass

    def compute_policy_density(self, reconciled_policy: dict) -> float:
        """Evaluate number of rules per secret in policy namespace."""
        secrets = reconciled_policy.get("secrets", {})
        rules = reconciled_policy.get("rules", [])
        num_secrets = len(secrets)
        if num_secrets == 0:
            return float(len(rules))
        return len(rules) / num_secrets

    def analyze_risk_factors(self, reconciled_policy: dict) -> Dict[str, Any]:
        """Scan resolved rules for overly permissive permissions."""
        rules = reconciled_policy.get("rules", [])
        risk_score = 0.0
        findings = []

        for rule in rules:
            res = rule.get("resource", "")
            eff = rule.get("effect", "deny")
            
            if eff == "allow":
                if res == "*" or res == "**" or "admin" in res:
                    risk_score += 25.0
                    findings.append(f"Overly permissive resource policy: allow to {res}")
                else:
                    risk_score += 5.0
            elif eff == "deny" and ("*" in res or "**" in res):
                risk_score -= 2.0  # Deny wildcard lowers risk score
                
        return {
            "risk_score": max(0.0, min(100.0, risk_score)),
            "risk_level": "critical" if risk_score >= 75.0 else "high" if risk_score >= 50.0 else "medium" if risk_score >= 25.0 else "low",
            "findings": findings
        }
