# Keycloak Client Configuration Security Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

class KeycloakClientPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "keycloak_client"

    def validate_redirect_uri(self, uri: str) -> bool:
        """Verify redirect URI is absolute and does not contain illegal wildcard structures."""
        if uri == "*":
            return True
        return uri.startswith("http://") or uri.startswith("https://") or uri.startswith("custom-app-scheme://")

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Keycloak client configuration JSON representation."""
        if not isinstance(policy_data, dict):
            return False
        clients = policy_data.get("clients", [])
        if not isinstance(clients, list):
            return False
        for client in clients:
            if not isinstance(client, dict):
                return False
            if "clientId" not in client or "enabled" not in client:
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit Keycloak clients for wildcard redirects, password grants, and missing consent screens."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        clients = context.get("clients", [])
        for idx, client in enumerate(clients):
            client_id = client.get("clientId", f"client_{idx}")
            enabled = client.get("enabled", True)
            redirect_uris = client.get("redirectUris", [])
            direct_grants = client.get("directAccessGrantsEnabled", False)
            public_client = client.get("publicClient", True)
            consent_required = client.get("consentRequired", False)

            if not enabled:
                continue

            # Rule 1: Wildcard Redirect URIs
            for uri in redirect_uris:
                if not self.validate_redirect_uri(uri):
                    findings.append(f"Client[{client_id}]: Invalid redirect URI format: '{uri}'.")
                    risk_score += 5.0
                if uri == "*" or "http://*" in uri or "https://*" in uri:
                    findings.append(f"Client[{client_id}]: Broad wildcard redirect URI '{uri}' allowed.")
                    risk_score += 45.0
                    remediations.append(f"Remove wildcard redirect URI '{uri}' from client '{client_id}' and list explicit paths.")
                elif "localhost" in uri and not public_client:
                    findings.append(f"Client[{client_id}]: Localhost redirect URI permitted for confidential client.")
                    risk_score += 20.0

            # Rule 2: Direct access grants (resource owner password credentials flow)
            if direct_grants:
                findings.append(f"Client[{client_id}]: Direct Access Grants (password credentials flow) enabled.")
                risk_score += 30.0
                remediations.append("Disable Direct Access Grants. Use Authorization Code Flow with PKCE instead.")

            # Rule 3: Implicit consent bypass for public clients
            if public_client and not consent_required:
                findings.append(f"Client[{client_id}]: Public client does not require user consent.")
                risk_score += 15.0
                remediations.append(f"Set 'consentRequired: true' for public client '{client_id}'.")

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
            "clients_audited": len(clients)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "keycloak_server_url": "https://identity.company.local/auth",
            "keycloak_realm": "production-realm",
            "keycloak_admin_user": "admin"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "clients.WebPortalClient", "effect": "allow"},
            {"resource": "clients.*.wildcard_redirects", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["OAuth 2.0 Security Best Current Practice", "CIS Keycloak Hardening", "NIST SP 800-63C"],
            "control_ids": ["KEYCLOAK-1.2", "KEYCLOAK-3.5", "IA-2"],
            "keycloak_supported_versions": ["21.0", "22.0", "23.0"]
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Confidential clients must always verify credentials using OAuth client secret bindings.",
            "Enable Proof Key for Code Exchange (PKCE) on all public client applications.",
            "Verify token lifetimes are restricted to short durations (e.g. 5 minutes access token)."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_clients_count": 1000.0,
            "default_access_token_lifespan_sec": 300.0,
            "max_redirect_uris_count": 50.0
        }
