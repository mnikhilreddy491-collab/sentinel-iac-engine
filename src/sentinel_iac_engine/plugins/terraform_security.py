# Terraform Security Group Validation Plugin
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

class TerraformSecurityPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "terraform_security"

    def validate_policy_schema(self, policy_data: dict) -> bool:
        return isinstance(policy_data, dict)

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        findings = []
        remediations = []
        risk_score = 0.0
        
        security_groups = context.get("security_groups", [])
        for idx, sg in enumerate(security_groups):
            sg_name = sg.get("name", "unknown")
            rules = sg.get("rules", [])
            
            for rule_idx, rule in enumerate(rules):
                port = rule.get("port")
                cidr_blocks = rule.get("cidr_blocks", [])
                
                # Check for public wide-open CIDR
                is_wide_open = "0.0.0.0/0" in cidr_blocks or "::/0" in cidr_blocks
                if is_wide_open:
                    if port in (22, 3389, 1433, 3306, 5432):
                        findings.append(f"Security group '{sg_name}' allows wide-open public access on database/management port {port}.")
                        risk_score += 50.0
                        remediations.append(f"Restrict CIDR blocks for port {port} in security group '{sg_name}'.")
                    elif port is None or port == "*":
                        findings.append(f"Security group '{sg_name}' has wide-open access on ALL ports.")
                        risk_score += 60.0
                        remediations.append(f"Remove wildcard port rules in security group '{sg_name}'.")

        risk_score = max(0.0, min(100.0, risk_score))
        severity = "critical" if risk_score >= 70.0 else "high" if risk_score >= 40.0 else "medium" if risk_score >= 15.0 else "info"
        
        return {
            "compliant": len(findings) == 0,
            "findings": findings,
            "remediations": remediations,
            "risk_score": risk_score,
            "severity": severity,
            "checks_run": len(security_groups) * 3
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {"allowed_admin_ip": "192.168.1.0/24"}

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [{"resource": "terraform.security_group.*", "effect": "allow"}]
