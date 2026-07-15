# Istio Service Mesh Authorization Policy Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

class IstioAuthorizationPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "istio_authorization"

    def validate_namespace_wildcard(self, ns: str) -> bool:
        """Validate Istio namespace pattern matchers."""
        if ns == "*":
            return True
        return bool(re.match(r"^[a-z0-9*-]+$", ns))

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Istio AuthorizationPolicy layout (spec rules with from, to, and when blocks)."""
        if not isinstance(policy_data, dict):
            return False
        spec = policy_data.get("spec")
        if not spec or not isinstance(spec, dict):
            return False
        rules = spec.get("rules", [])
        if not isinstance(rules, list):
            return False
        for rule in rules:
            if not isinstance(rule, dict):
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit AuthorizationPolicies for unauthenticated namespaces, wildcards, and open ports."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        spec = context.get("spec", {})
        action = spec.get("action", "ALLOW")
        rules = spec.get("rules", [])

        # Rule 1: Action check
        if action.upper() not in ("ALLOW", "DENY", "AUDIT", "CUSTOM"):
            findings.append(f"Spec: Unknown policy enforcement action '{action}'.")
            risk_score += 10.0

        for idx, rule in enumerate(rules):
            from_blocks = rule.get("from", [])
            to_blocks = rule.get("to", [])
            when_blocks = rule.get("when", [])

            # Rule 2: Unauthenticated source checks
            if not from_blocks and action.upper() == "ALLOW":
                findings.append(f"Rule[{idx}]: ALLOW rule does not specify any source ('from' block is empty).")
                risk_score += 45.0
                remediations.append("Define specific source namespaces or principals instead of allowing all traffic.")

            for f_idx, fb in enumerate(from_blocks):
                source = fb.get("source", {})
                principals = source.get("principals", [])
                namespaces = source.get("namespaces", [])

                if not principals and not namespaces:
                    findings.append(f"Rule[{idx}].From[{f_idx}]: Source block specifies neither namespaces nor principals.")
                    risk_score += 30.0

                if "*" in principals or "*" in namespaces:
                    findings.append(f"Rule[{idx}].From[{f_idx}]: Broad wildcard principal or namespace '*' detected.")
                    risk_score += 35.0
                    remediations.append("Restrict traffic to explicit authenticated ServiceAccounts or namespaces.")

            # Rule 3: Permissive target checks
            for t_idx, tb in enumerate(to_blocks):
                operation = tb.get("operation", {})
                ports = operation.get("ports", [])
                methods = operation.get("methods", [])

                if "*" in ports or not ports:
                    if action.upper() == "ALLOW":
                        findings.append(f"Rule[{idx}].To[{t_idx}]: Wildcard or empty ports target allowed.")
                        risk_score += 25.0
                        remediations.append("Specify explicit target destination ports (e.g. port: '8080').")

                if "*" in methods:
                    findings.append(f"Rule[{idx}].To[{t_idx}]: Wildcard method '*' allowed.")
                    risk_score += 15.0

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
            "rules_audited": len(rules)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "istio_trust_domain": "cluster.local",
            "istio_mutual_tls_mode": "STRICT",
            "istio_ingress_gateway_port": 443
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "spec.rules.*.from.*.source.namespaces", "effect": "allow"},
            {"resource": "spec.rules.*.from.*.source.principals.*", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS Istio Benchmark", "SOC2 Type II", "NIST SP 800-204B"],
            "control_ids": ["ISTIO-3.1", "ISTIO-5.2", "AC-4"],
            "istio_api_version": "security.istio.io/v1beta1"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Enable STRICT mutual TLS (mTLS) cluster-wide to prevent unauthenticated mesh traffic.",
            "Avoid empty 'from' blocks inside ALLOW authorization policies.",
            "Periodically audit AuthorizationPolicy rules against current service dependencies."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_mesh_namespaces": 5000.0,
            "default_handshake_timeout_ms": 10000.0,
            "max_rules_count": 100.0
        }
