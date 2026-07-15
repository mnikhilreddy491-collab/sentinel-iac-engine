# Snowflake Data Security and Masking Policy Audit Plugin
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

class SnowflakePoliciesPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "snowflake_policies"

    def validate_policy_schema(self, policy_data: dict) -> bool:
        if not isinstance(policy_data, dict):
            return False
        if "rules" in policy_data and not isinstance(policy_data["rules"], list):
            return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        findings = []
        remediations = []
        risk_score = 0.0
        
        tables = context.get("tables", [])
        for idx, table in enumerate(tables):
            name = table.get("name", "unknown")
            columns = table.get("columns", [])
            owner_role = table.get("owner_role", "PUBLIC")
            
            # Rule 1: ACCOUNTADMIN should not own normal data tables
            if owner_role in ("ACCOUNTADMIN", "SECURITYADMIN"):
                findings.append(f"Table '{name}' owned by superuser role '{owner_role}'.")
                risk_score += 30.0
                remediations.append(f"Transfer ownership of table '{name}' to a functional role.")
                
            # Rule 2: Columns containing sensitive tags must have a MASKING POLICY
            for col in columns:
                col_name = col.get("name", "")
                tag = col.get("tag", "").upper()
                masking_policy = col.get("masking_policy")
                
                if tag in ("PII", "SSN", "CREDIT_CARD", "PASSWORD") and not masking_policy:
                    findings.append(f"Sensitive column '{col_name}' in table '{name}' has no masking policy applied.")
                    risk_score += 40.0
                    remediations.append(f"Apply a dynamic masking policy to column '{col_name}'.")

        risk_score = max(0.0, min(100.0, risk_score))
        severity = "critical" if risk_score >= 70.0 else "high" if risk_score >= 40.0 else "medium" if risk_score >= 15.0 else "info"
        
        return {
            "compliant": len(findings) == 0,
            "findings": findings,
            "remediations": remediations,
            "risk_score": risk_score,
            "severity": severity,
            "checks_run": len(tables) * 3
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {"snowflake_role": "SYSADMIN"}

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [{"resource": "snowflake.table.*", "effect": "allow"}]
