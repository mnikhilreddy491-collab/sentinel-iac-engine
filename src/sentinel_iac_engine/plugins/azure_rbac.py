# Azure RBAC Policy and Security Analyzer
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Dangerous Azure Actions that allow credential access or access package modifications
AZURE_DANGEROUS_ACTIONS = {
    "Microsoft.Authorization/*/Write",
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Resources/deployments/write",
    "Microsoft.Compute/virtualMachines/runCommand/action",
    "Microsoft.KeyVault/vaults/secrets/read"
}

class AzureRbacPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "azure_rbac"

    def validate_action_name(self, action: str) -> bool:
        """Verify Azure Action name conforms to ResourceProvider/ResourceType/Action pattern."""
        if action == "*":
            return True
        if "/" not in action:
            return False
        parts = action.split("/")
        if len(parts) < 2:
            return False
        # Matches namespace (e.g. Microsoft.Compute)
        namespace = parts[0]
        if not re.match(r"^[a-zA-Z0-9.*]+$", namespace):
            return False
        return True

    def validate_scope(self, scope: str) -> bool:
        """Validate Azure Scope formats (subscription, resource group, provider path)."""
        if scope == "/":
            return True
        sub_pattern = r"^/subscriptions/[a-fA-F0-9-]{36}(/resourceGroups/[a-zA-Z0-9-_.]+)?$"
        return bool(re.match(sub_pattern, scope)) or scope.startswith("/providers/")

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Azure Role Definition layout."""
        if not isinstance(policy_data, dict):
            return False
        properties = policy_data.get("properties")
        if not properties or not isinstance(properties, dict):
            return False
        
        # Verify permissions block
        perms = properties.get("permissions", [])
        if not isinstance(perms, list):
            return False
        for perm in perms:
            if not isinstance(perm, dict):
                return False
            if "actions" not in perm or "notActions" not in perm:
                return False
            if not isinstance(perm["actions"], list) or not isinstance(perm["notActions"], list):
                return False
        
        # Verify assignable scopes
        scopes = properties.get("assignableScopes", [])
        if not isinstance(scopes, list):
            return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Perform security audits on Azure Actions, Scope limits, and role properties."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        properties = context.get("properties", {})
        perms = properties.get("permissions", [])
        scopes = properties.get("assignableScopes", [])

        # Rule 1: Subscription scope wildcards
        for scope in scopes:
            if not self.validate_scope(scope):
                findings.append(f"Scope: Invalid scope pattern '{scope}'.")
                risk_score += 10.0
            if scope == "/" or (scope.startswith("/subscriptions/") and "resourceGroups" not in scope):
                findings.append(f"Scope: Role is assignable at broad subscription or root scope '{scope}'.")
                risk_score += 20.0
                remediations.append("Restrict AssignableScopes to specific resource groups or resources.")

        # Auditing perms
        for idx, perm in enumerate(perms):
            actions = perm.get("actions", [])
            not_actions = perm.get("notActions", [])

            for act in actions:
                if not self.validate_action_name(act):
                    findings.append(f"Perm[{idx}]: Invalid Azure action format: '{act}'.")
                    risk_score += 5.0
                
                # Rule 2: Check wildcard permissions
                if act == "*" or act.endswith("/*"):
                    findings.append(f"Perm[{idx}]: Broad wildcard action '{act}' permitted.")
                    risk_score += 35.0
                    remediations.append("Limit actions list to specific resource provider operations.")

                # Rule 3: Check dangerous actions
                if act in AZURE_DANGEROUS_ACTIONS:
                    findings.append(f"Perm[{idx}]: Critical administrative control action '{act}' allowed.")
                    risk_score += 40.0
                    remediations.append(f"Remove dangerous capability '{act}' from general user roles.")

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
            "permissions_audited": len(perms)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "azure_default_tenant_id": "00000000-0000-0000-0000-000000000000",
            "azure_token_expiry_min": 60,
            "azure_keyvault_secret_retention_days": 90
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "/subscriptions/*/resourceGroups/Prod-RG", "effect": "allow"},
            {"resource": "Microsoft.Authorization/*/Write", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS Azure Foundations Benchmark", "SOC2 Type II"],
            "control_ids": ["AZURE-1.1", "AZURE-2.14", "AC-3"],
            "azure_api_version": "2022-04-01"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Limit AssignableScopes to prevent horizontal privilege escalation.",
            "Use custom Role Definitions rather than standard Owner or Contributor when enforcing least privilege.",
            "Periodically purge unassigned Role Assignments."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_assignable_scopes": 20.0,
            "max_actions_per_perm": 1000.0,
            "role_definition_max_size": 128.0
        }

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Validate GUID parameters."""
        if "tenant_id" in params:
            tenant = str(params["tenant_id"])
            if not re.match(r"^[a-fA-F0-9-]{36}$", tenant):
                return False
        return True
