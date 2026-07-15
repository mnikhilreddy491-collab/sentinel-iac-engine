# AWS KMS Key Rotation Security Audit Plugin
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

class AwsKmsRotationPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "aws_kms_rotation"

    def validate_policy_schema(self, policy_data: dict) -> bool:
        return isinstance(policy_data, dict)

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        findings = []
        remediations = []
        risk_score = 0.0
        
        keys = context.get("keys", [])
        for idx, key in enumerate(keys):
            key_id = key.get("key_id", "unknown")
            description = key.get("description", "")
            enabled = key.get("enabled", True)
            key_rotation_enabled = key.get("key_rotation_enabled", False)
            key_manager = key.get("key_manager", "CUSTOMER")
            
            # Check only active customer managed keys
            if enabled and key_manager == "CUSTOMER":
                if not key_rotation_enabled:
                    findings.append(f"KMS Customer Managed Key '{key_id}' does not have automatic key rotation enabled.")
                    risk_score += 25.0
                    remediations.append(f"Enable automatic key rotation for KMS Key '{key_id}'.")

        risk_score = max(0.0, min(100.0, risk_score))
        severity = "medium" if risk_score >= 20.0 else "info"
        
        return {
            "compliant": len(findings) == 0,
            "findings": findings,
            "remediations": remediations,
            "risk_score": risk_score,
            "severity": severity,
            "checks_run": len(keys) * 2
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {"kms_rotation_interval_days": 365}

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [{"resource": "arn:aws:kms:*:*:key/*", "effect": "allow"}]
