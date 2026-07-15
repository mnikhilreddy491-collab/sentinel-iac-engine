# HashiCorp Vault Capabilities and Path Secrets Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Standard Vault capability keywords
VAULT_CAPABILITIES = {"create", "read", "update", "delete", "list", "sudo", "deny", "write"}

# Sensitive system/auth mount paths in Vault
SENSITIVE_VAULT_PATHS = {
    "sys/auth", "sys/policy", "sys/policies", "sys/rotate", "sys/seal", "sys/unseal",
    "sys/mounts", "auth/token/create", "auth/token/lookup", "auth/token/revoke"
}

class VaultSecretsPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "vault_secrets"

    def validate_capability_list(self, capabilities: list) -> bool:
        """Check if capabilities contain only valid Vault HCL values."""
        if not isinstance(capabilities, list):
            return False
        for cap in capabilities:
            if cap.lower() not in VAULT_CAPABILITIES:
                return False
        return True

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify standard Vault HCL policy dictionary mappings."""
        if not isinstance(policy_data, dict):
            return False
        if "path" not in policy_data:
            return False
            
        paths = policy_data["path"]
        if not isinstance(paths, dict):
            return False
            
        for path_str, path_conf in paths.items():
            if not isinstance(path_conf, dict):
                return False
            if "capabilities" not in path_conf or not isinstance(path_conf["capabilities"], list):
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit Vault path capabilities and deny sudo/write privilege allocations on critical paths."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0
        
        paths = context.get("path", {})
        for path_str, path_conf in paths.items():
            capabilities = path_conf.get("capabilities", [])
            
            # Normalize to lowercase list
            capabilities = [c.lower() for c in capabilities]
            
            # Rule 1: Validate capabilities format
            if not self.validate_capability_list(capabilities):
                findings.append(f"Path '{path_str}': Invalid capability entry detected: {capabilities}.")
                risk_score += 10.0
                
            # Rule 2: Check for deny overrides
            if "deny" in capabilities and len(capabilities) > 1:
                findings.append(f"Path '{path_str}': Deny capability combined with other permissions.")
                risk_score += 5.0

            # Rule 3: Sudo capability checks
            if "sudo" in capabilities:
                findings.append(f"Path '{path_str}' permits dangerous 'sudo' capability.")
                risk_score += 45.0
                remediations.append(f"Remove 'sudo' from path '{path_str}'. Vault sudo enables policy bypass.")
                
            # Rule 4: Global wildcards check
            if path_str == "*" or path_str == "sys/*":
                dangerous_ops = {"write", "delete", "sudo", "update", "create"}
                if set(capabilities).intersection(dangerous_ops):
                    findings.append(f"Root path mapping '{path_str}' allows write/delete/sudo actions.")
                    risk_score += 50.0
                    remediations.append("Scope wildcards to lower levels. Avoid root level '*' write allocations.")
                    
            # Rule 5: Token configuration and system endpoints checks
            for sens_path in SENSITIVE_VAULT_PATHS:
                if path_str.startswith(sens_path):
                    critical_ops = {"create", "update", "delete", "sudo"}
                    if set(capabilities).intersection(critical_ops):
                        findings.append(f"Endpoint '{path_str}' grants administrative capabilities to sensitive path '{sens_path}'.")
                        risk_score += 35.0
                        remediations.append(f"Limit access to {sens_path} path. Restrict to internal system tokens only.")
                        
            # Rule 6: Transit engine check (key mutation checks)
            if "transit/keys" in path_str:
                if "delete" in capabilities or "sudo" in capabilities:
                    findings.append(f"Cryptographic key management path '{path_str}' allows delete/deletion or sudo.")
                    risk_score += 25.0
                    remediations.append("Configure transit key policy without 'delete' or 'sudo' to protect encryption keys.")

        risk_score = max(0.0, min(100.0, risk_score))
        if risk_score >= 70.0:
            severity = "critical"
        elif risk_score >= 45.0:
            severity = "high"
        elif risk_score >= 20.0:
            severity = "medium"

        return {
            "compliant": len(findings) == 0,
            "findings": findings,
            "remediations": remediations,
            "risk_score": risk_score,
            "severity": severity,
            "paths_checked": len(paths)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "vault_default_engine": "kv-v2",
            "vault_max_lease_ttl": "768h",
            "vault_token_type": "service"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "sys/auth", "effect": "deny"},
            {"resource": "secret/data/common/*", "effect": "allow"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "standards": ["PCI-DSS v4.0", "ISO-27001 Annex A", "SOC2 CC6.1"],
            "frameworks": ["PCI-DSS v4.0", "ISO-27001 Annex A", "SOC2 CC6.1"],
            "control_ids": ["A.12.4.1", "A.12.4.3", "CC6.3"],
            "engine_support": ["kv", "transit", "database", "pki", "ssh", "aws"]
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Use Vault dynamic database secrets instead of long-lived static keys.",
            "Verify policies are attached to active Vault Identity Entities and Groups.",
            "Ensure 'sys/*' policies do not allow general user token unsealing operations.",
            "Validate policy structure by running 'vault policy write' test runs.",
            "Configure audit devices on all Vault instances to capture system changes."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "default_lease_decay_rate": 0.005,
            "vault_max_path_segments": 16.0,
            "default_token_ttl_seconds": 2764800.0
        }


    def validate_auth_backend_paths(self, path: str) -> bool:
        """Check if paths match standard authentication backends."""
        backends = {"auth/userpass", "auth/ldap", "auth/github", "auth/oidc", "auth/kubernetes", "auth/token", "auth/approle"}
        return any(path.startswith(b) for b in backends)

    def validate_lease_ttl_duration(self, duration: str) -> bool:
        """Check if duration string follows HCL seconds/hours/days format."""
        return bool(re.match(r"^\d+[shd]$", duration))

    def generate_vault_cli_commands(self) -> List[str]:
        """Return list of standard Vault CLI commands for auditing."""
        return ["vault login", "vault token create", "vault policy write", "vault secrets enable", "vault write", "vault read", "vault delete"]

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Verify standard Vault HCL syntax configurations."""
        if "max_ttl" in params:
            ttl = str(params["max_ttl"])
            if not re.match(r"^\d+[smh]$", ttl):
                return False
        return True
