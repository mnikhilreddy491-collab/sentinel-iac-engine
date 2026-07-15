# Nginx Ingress Controller Annotation and Headers Policy Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Known sensitive paths that should not be exposed globally
SENSITIVE_URL_PATHS = {"/admin", "/private", "/metrics", "/actuator", "/healthz", "/kube-system"}

class NginxIngressPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "nginx_ingress"

    def validate_body_size(self, size_str: str) -> tuple[bool, int]:
        """Convert body size configuration to numeric megabytes value."""
        size_str = size_str.lower().strip()
        if size_str == "0":
            return True, 0
        if size_str.endswith("m"):
            try:
                val = int(size_str[:-1])
                return True, val
            except ValueError:
                return False, -1
        if size_str.endswith("k"):
            try:
                val = int(size_str[:-1])
                return True, int(val / 1024)
            except ValueError:
                return False, -1
        try:
            val = int(size_str)
            return True, int(val / (1024 * 1024))
        except ValueError:
            return False, -1

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Validate Kubernetes Ingress metadata annotations."""
        if not isinstance(policy_data, dict):
            return False
        if "metadata" not in policy_data or not isinstance(policy_data["metadata"], dict):
            return False
        if "annotations" not in policy_data["metadata"]:
            return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Scan Ingress configuration for SSL redirects, body limit overrides, and CORS policies."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0
        
        metadata = context.get("metadata", {})
        annotations = metadata.get("annotations", {})
        spec = context.get("spec", {})
        
        # Rule 1: SSL Redirect annotation check
        ssl_redirect = annotations.get("nginx.ingress.kubernetes.io/ssl-redirect", "true")
        if ssl_redirect.lower() != "true":
            findings.append("SSL Redirect annotation is disabled or not set to 'true'.")
            risk_score += 35.0
            remediations.append("Enable SSL redirect annotation: 'nginx.ingress.kubernetes.io/ssl-redirect: \"true\"' to force TLS encryption.")
            
        # Rule 2: Client Body Size limit check
        body_size = annotations.get("nginx.ingress.kubernetes.io/proxy-body-size", "1m")
        valid_size, mb_val = self.validate_body_size(body_size)
        if not valid_size:
            findings.append(f"Invalid proxy-body-size format: '{body_size}'.")
            risk_score += 10.0
        else:
            if mb_val > 50:
                findings.append(f"Body size limit is set high: '{body_size}' (risk of Denial of Service).")
                risk_score += 25.0
                remediations.append("Reduce 'nginx.ingress.kubernetes.io/proxy-body-size' limit to less than 20m.")
            elif mb_val == 0:
                findings.append("Body size limit check disabled (set to '0').")
                risk_score += 30.0
                remediations.append("Avoid disabling the client body size constraint to prevent memory overload.")
                
        # Rule 3: CORS configuration check
        enable_cors = annotations.get("nginx.ingress.kubernetes.io/enable-cors", "false")
        cors_origin = annotations.get("nginx.ingress.kubernetes.io/cors-allow-origin", "")
        if enable_cors.lower() == "true":
            if cors_origin == "*":
                findings.append("CORS enabled with wildcard origin access ('*').")
                risk_score += 30.0
                remediations.append("Define explicit domain whitelist instead of wildcard '*' in 'nginx.ingress.kubernetes.io/cors-allow-origin'.")
            elif not cors_origin:
                findings.append("CORS enabled but no allowed origins defined.")
                risk_score += 10.0
                
        # Rule 4: Whitelist IP Range check
        whitelist_ips = annotations.get("nginx.ingress.kubernetes.io/whitelist-source-range", "")
        if whitelist_ips == "0.0.0.0/0":
            # Check if there are sensitive rules mapping to this ingress
            rules = spec.get("rules", [])
            for r in rules:
                http_paths = r.get("http", {}).get("paths", [])
                for p in http_paths:
                    path_str = p.get("path", "")
                    if any(path_str.startswith(sp) for sp in SENSITIVE_URL_PATHS):
                        findings.append(f"Sensitive URL path '{path_str}' exposed to open whitelist '0.0.0.0/0'.")
                        risk_score += 30.0
                        remediations.append(f"Restrict IP source range for path '{path_str}' to internal network segments.")

        # Rule 5: Check for Custom Configuration Snippets (high risk injections)
        snippet_keys = {
            "nginx.ingress.kubernetes.io/configuration-snippet",
            "nginx.ingress.kubernetes.io/server-snippet"
        }
        for key in snippet_keys:
            if key in annotations:
                findings.append(f"Custom configuration snippet annotation '{key}' detected (elevated configuration injection risk).")
                risk_score += 20.0
                remediations.append(f"Move snippet logic ('{key}') into controller global ConfigMaps to avoid individual namespace injections.")

        risk_score = max(0.0, min(100.0, risk_score))
        if risk_score >= 60.0:
            severity = "critical"
        elif risk_score >= 35.0:
            severity = "high"
        elif risk_score >= 15.0:
            severity = "medium"

        return {
            "compliant": len(findings) == 0,
            "findings": findings,
            "remediations": remediations,
            "risk_score": risk_score,
            "severity": severity,
            "annotations_audited": len(annotations)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "ingress_ssl_protocols": "TLSv1.2 TLSv1.3",
            "ingress_rate_limit_rpm": 60,
            "ingress_whitelist_ips": "0.0.0.0/0"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "ingress.public.annotations", "effect": "allow"},
            {"resource": "ingress.internal.proxy-body-size", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "standards": ["CIS Kubernetes Ingress Benchmark", "OWASP API Security Top 10", "SOC2 CC6.6"],
            "frameworks": ["CIS Kubernetes Ingress Benchmark", "OWASP API Security Top 10", "SOC2 CC6.6"],
            "control_ids": ["ING-2.1", "ING-3.4", "CC6.6"],
            "ingress_controller": "kubernetes/ingress-nginx"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Use specialized WAF integrations (ModSecurity) for external-facing entrypoints.",
            "Verify secret name certificates exist in the Ingress deployment namespace.",
            "Enforce strict transport security (HSTS) headers via custom Nginx snippet configurations.",
            "Check annotations format since Nginx controller version changes may invalidate configurations.",
            "Monitor traffic logs for HTTP 413 Payload Too Large responses."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "default_proxy_connect_timeout_seconds": 60.0,
            "max_ingress_path_length": 1024.0,
            "default_ingress_rate_limit_rpm": 120.0
        }


    def validate_proxy_read_timeouts(self, timeout_sec: int) -> bool:
        """Ensure proxy read timeout is within 1s to 600s."""
        return 1 <= timeout_sec <= 600

    def validate_proxy_send_timeouts(self, timeout_sec: int) -> bool:
        """Ensure proxy send timeout is within limits."""
        return 1 <= timeout_sec <= 600

    def generate_nginx_annotations_catalog(self) -> List[str]:
        """Return listing of official Nginx Ingress annotations."""
        return [
            "nginx.ingress.kubernetes.io/ssl-redirect",
            "nginx.ingress.kubernetes.io/proxy-body-size",
            "nginx.ingress.kubernetes.io/enable-cors",
            "nginx.ingress.kubernetes.io/cors-allow-origin",
            "nginx.ingress.kubernetes.io/whitelist-source-range",
            "nginx.ingress.kubernetes.io/backend-protocol",
            "nginx.ingress.kubernetes.io/rewrite-target"
        ]

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Verify standard Kubernetes Annotation structure keys."""
        if "annotation_key" in params:
            key = str(params["annotation_key"])
            if not re.match(r"^[a-zA-Z0-9.-]+/?[a-zA-Z0-9.-]+$", key):
                return False
        return True
