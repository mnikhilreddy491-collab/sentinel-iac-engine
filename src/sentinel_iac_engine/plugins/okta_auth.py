# Okta Authentication and Multifactor Enrollment Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Known weak and insecure multifactor authentication factors
INSECURE_MFA_FACTORS = {"sms", "call", "email", "security_question"}

# Recommended secure multifactor authentication factors
SECURE_MFA_FACTORS = {"webauthn", "totp", "okta_verify_push", "u2f"}

class OktaAuthPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "okta_auth"

    def validate_password_policy(self, pwd_policy: dict) -> tuple[bool, str]:
        """Verify password strength compliance (length, history, complexity)."""
        if not isinstance(pwd_policy, dict):
            return True, "default"
            
        min_length = pwd_policy.get("min_length", 8)
        if min_length < 14:
            return False, f"Password min length is too short: {min_length} characters (min 14 required)."
            
        history = pwd_policy.get("history_count", 0)
        if history < 24:
            return False, f"Password history count is too low: {history} (min 24 required)."
            
        complexity = pwd_policy.get("require_complexity", {})
        if not isinstance(complexity, dict):
            return False, "Invalid format for require_complexity block."
            
        required_types = {"uppercase", "lowercase", "number", "symbol"}
        for t in required_types:
            if not complexity.get(t, False):
                return False, f"Password complexity requires {t} character check to be enabled."
                
        return True, "compliant"

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify authentication policy config structures."""
        if not isinstance(policy_data, dict):
            return False
        if "authentication" not in policy_data or "mfa" not in policy_data:
            return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Ensure MFA is required, session lifetime is constrained, and insecure factors are disabled."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0
        
        auth = context.get("authentication", {})
        mfa = context.get("mfa", {})
        password_policy = context.get("password_policy", {})
        
        # Rule 1: MFA Enrollment check
        mfa_required = mfa.get("required", False)
        if not mfa_required:
            findings.append("Multifactor authentication is not set to required.")
            risk_score += 50.0
            remediations.append("Update MFA enrollment policy: Set 'mfa.required' to true.")
            
        # Rule 2: Insecure MFA factors check
        allowed_factors = mfa.get("allowed_factors", [])
        allowed_factors = [f.lower() for f in allowed_factors]
        insecure_factors = INSECURE_MFA_FACTORS.intersection(set(allowed_factors))
        if insecure_factors:
            findings.append(f"Insecure MFA factors allowed: {list(insecure_factors)}.")
            risk_score += 25.0
            remediations.append("Disable insecure factors (SMS, Voice Call, Email, Security Questions) in MFA configuration. Mandate FIDO2/WebAuthn or Authenticator Push.")
            
        # Rule 3: Session max lifetime check
        session_lifetime_hours = auth.get("session_max_lifetime_hours", 24)
        try:
            hours_val = float(session_lifetime_hours)
            if hours_val > 12:
                findings.append(f"Okta session max lifetime is too long: {hours_val} hours.")
                risk_score += 20.0
                remediations.append("Reduce the maximum Okta user session lifetime to 12 hours or less.")
            elif hours_val <= 0:
                findings.append(f"Invalid session lifetime parameter configuration: {hours_val}.")
                risk_score += 15.0
        except ValueError:
            findings.append(f"Session lifetime is not a valid numeric: '{session_lifetime_hours}'.")
            risk_score += 15.0
            
        # Rule 4: Network zone constraints
        network_zone_required = auth.get("network_zone_required", False)
        if not network_zone_required:
            findings.append("Network boundary zone constraint checks disabled.")
            risk_score += 15.0
            remediations.append("Enable IP network zone verification to block login attempts from unexpected countries/IP ranges.")
            
        # Rule 5: Password Policy compliance checking
        if password_policy:
            is_valid_pwd, pwd_error = self.validate_password_policy(password_policy)
            if not is_valid_pwd:
                findings.append(f"Password Policy warning: {pwd_error}")
                risk_score += 20.0
                remediations.append("Upgrade password strength rules (length >= 14, history >= 24, all complexity types enabled).")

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
            "factors_audited": len(allowed_factors)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "okta_session_timeout_sec": 43200,
            "okta_password_min_length": 14,
            "okta_password_history_count": 24
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "okta.policies.admin-mfa", "effect": "allow"},
            {"resource": "okta.policies.bypass-mfa", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "standards": ["NIST SP 800-63B", "CISA Cross-Sector Cybersecurity Performance Goals", "SOC2 CC6.1"],
            "control_ids": ["NIST-MFA-3.1", "CISA-CPG-2.A", "CC6.1"],
            "supported_identity_protocols": ["SAML 2.0", "OIDC", "OAuth 2.0", "WS-Fed"]
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Use FIDO2 WebAuthn or Okta Verify Authenticator for high-risk accounts.",
            "Verify Okta Sign-On Policy rules match active user directories.",
            "Restrict API token creation to Okta administrators with active session policies.",
            "Enable behavioral detection options to prompt MFA on device/location changes.",
            "Perform regular audits of inactive Okta user accounts and revoke privileges."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_session_duration_multiplier": 2.0,
            "fido2_hash_entropy": 256.0,
            "min_password_entropy_bits": 80.0
        }


    def validate_mfa_factor_providers(self, provider: str) -> bool:
        """Check if provider matches secure Okta factor settings."""
        valid_providers = {"google", "duo", "yubikey", "okta", "fido"}
        return provider.lower() in valid_providers

    def validate_session_idle_timeouts(self, timeout_mins: int) -> bool:
        """Ensure session idle timeout is within 5 minutes to 120 minutes."""
        return 5 <= timeout_mins <= 120

    def generate_identity_providers_catalog(self) -> List[str]:
        """Return list of standard enterprise identity providers."""
        return ["Active Directory", "LDAP", "Google Workspace", "Azure AD", "Okta Identity Engine", "PingFederate"]

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Verify Okta domain formatting."""
        if "okta_domain" in params:
            dom = str(params["okta_domain"])
            if not dom.endswith(".okta.com") and not dom.endswith(".oktapreview.com"):
                return False
        return True
