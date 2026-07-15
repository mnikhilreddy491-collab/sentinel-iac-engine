# Google Cloud IAM Policy and Security Analyzer
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# GCP primitive roles that are discouraged in favor of predefined/custom roles
PRIMITIVE_ROLES = {"roles/owner", "roles/editor", "roles/viewer"}

# Highly sensitive administrative permissions
SENSITIVE_PERMISSIONS = {
    "iam.serviceAccounts.createKey",
    "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.actAs",
    "resourcemanager.projects.setIamPolicy"
}

class GcpIamPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "gcp_iam"

    def validate_role_format(self, role: str) -> bool:
        """Check if role conforms to GCP standard naming patterns."""
        if role == "*":
            return True
        # Standard: roles/Service.roleName, custom: projects/projectId/roles/roleName
        if role.startswith("roles/"):
            return len(role) > 6
        if role.startswith("projects/") or role.startswith("organizations/"):
            return "/roles/" in role
        return False

    def validate_member_format(self, member: str) -> bool:
        """Validate GCP IAM member prefixes (user, serviceAccount, group, domain, allUsers, allAuthenticatedUsers)."""
        if member in ("*", "allUsers", "allAuthenticatedUsers"):
            return True
        if ":" not in member:
            return False
        prefix, value = member.split(":", 1)
        valid_prefixes = {"user", "serviceAccount", "group", "domain", "projectOwner", "projectEditor", "projectViewer"}
        if prefix not in valid_prefixes:
            return False
        if prefix in ("user", "serviceAccount") and "@" not in value:
            return False
        return True

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify GCP IAM policy schema layout (bindings list with role and members)."""
        if not isinstance(policy_data, dict):
            return False
        bindings = policy_data.get("bindings")
        if bindings is None:
            return False
        if not isinstance(bindings, list):
            return False
        for binding in bindings:
            if not isinstance(binding, dict):
                return False
            if "role" not in binding or "members" not in binding:
                return False
            if not isinstance(binding["members"], list):
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit GCP bindings for primitive roles, public member access, and privilege escalation."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        bindings = context.get("bindings", [])
        for idx, binding in enumerate(bindings):
            role = binding.get("role", "")
            members = binding.get("members", [])
            condition = binding.get("condition")

            # Validate role format
            if not self.validate_role_format(role):
                findings.append(f"Binding[{idx}]: Invalid role format: '{role}'.")
                risk_score += 10.0

            # Rule 1: Flag primitive roles
            if role in PRIMITIVE_ROLES:
                findings.append(f"Binding[{idx}]: Primitive role '{role}' is used.")
                risk_score += 25.0
                remediations.append(f"Replace primitive role '{role}' with a fine-grained predefined or custom role.")

            # Rule 2: Check for public access
            public_members = [m for m in members if m in ("allUsers", "allAuthenticatedUsers")]
            if public_members:
                findings.append(f"Binding[{idx}]: Public access permitted via members {public_members} for role '{role}'.")
                risk_score += 50.0
                remediations.append(f"Remove public identifiers {public_members} from IAM policy bindings.")

            # Rule 3: Check members syntax
            for m in members:
                if not self.validate_member_format(m):
                    findings.append(f"Binding[{idx}]: Invalid member format: '{m}'.")
                    risk_score += 5.0

            # Rule 4: Audit sensitive service account management actions
            if "roles/iam.serviceAccountUser" in role or "roles/iam.serviceAccountKeyAdmin" in role:
                findings.append(f"Binding[{idx}]: Sensitive Service Account management role '{role}' assigned.")
                risk_score += 30.0
                remediations.append("Apply IAM conditions to restrict service account token generation and key creation.")

        # Risk scoring bounds
        risk_score = max(0.0, min(100.0, risk_score))
        if risk_score >= 65.0:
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
            "bindings_audited": len(bindings)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "gcp_default_project": "my-secure-gcp-project",
            "gcp_key_rotation_days": 90,
            "gcp_audit_log_retention_days": 365
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "projects/my-secure-gcp-project/roles/CustomAuditor", "effect": "allow"},
            {"resource": "roles/owner", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS GCP Foundations Benchmark", "PCI-DSS", "HIPAA Security Rule"],
            "control_ids": ["GCP-1.1", "GCP-1.2", "GCP-1.16", "PCI-7.1"],
            "gcp_api_version": "v1"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Use Custom Roles instead of Primitive roles whenever possible.",
            "Verify all Service Account Users are restricted using IAM Conditions.",
            "Audit public bucket permissions periodically for 'allUsers'."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_members_per_binding": 250.0,
            "default_key_expiry_sec": 7776000.0,
            "max_custom_roles_per_project": 100.0
        }

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Validate GCP project name and region constraints."""
        if "project_id" in params:
            pid = str(params["project_id"])
            if not re.match(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", pid):
                return False
        return True
