# Kubernetes RBAC Policy and Security Gatekeeper
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Standard Kubernetes API Groups
K8S_API_GROUPS = {
    "", "apps", "autoscaling", "batch", "networking.k8s.io", "policy", "rbac.authorization.k8s.io",
    "storage.k8s.io", "apiextensions.k8s.io", "admissionregistration.k8s.io", "scheduling.k8s.io",
    "coordination.k8s.io", "certificates.k8s.io"
}

# Standard Kubernetes Core Resources
K8S_CORE_RESOURCES = {
    "pods", "pods/exec", "pods/portforward", "pods/log", "services", "endpoints", "configmaps", 
    "secrets", "persistentvolumeclaims", "nodes", "namespaces", "events", "persistentvolumes",
    "replicationcontrollers"
}

# Standard Kubernetes Sub-resources or extensions
K8S_EXTENSION_RESOURCES = {
    "deployments", "statefulsets", "daemonsets", "replicasets", "cronjobs", "jobs", "ingresses",
    "networkpolicies", "roles", "clusterroles", "rolebindings", "clusterrolebindings"
}

# Critical Kubernetes privilege Escalation verbs
DANGEROUS_VERBS = {"escalate", "bind", "impersonate"}

class K8sRbacPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "k8s_rbac"

    def validate_api_group(self, group: str) -> bool:
        """Verify API group name conforms to Kubernetes specifications."""
        if group == "*":
            return True
        return group in K8S_API_GROUPS or re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", group) is not None

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify standard K8s Role/ClusterRole schemas."""
        if not isinstance(policy_data, dict):
            return False
        
        # Verify basic structure
        kind = policy_data.get("kind", "Role")
        if kind not in ("Role", "ClusterRole"):
            return False
            
        rules = policy_data.get("rules", [])
        if not isinstance(rules, list):
            return False
            
        for rule in rules:
            if not isinstance(rule, dict):
                return False
            if "verbs" not in rule or not isinstance(rule["verbs"], list):
                return False
            if "resources" not in rule or not isinstance(rule["resources"], list):
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Detect unsafe verb combinations, wildcards, and core privilege escalation paths."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0
        
        rules = context.get("rules", [])
        kind = context.get("kind", "Role")
        
        for idx, rule in enumerate(rules):
            verbs = rule.get("verbs", [])
            resources = rule.get("resources", [])
            api_groups = rule.get("apiGroups", [""])
            
            # Rule 1: Wildcard checks
            if "*" in verbs:
                findings.append(f"Rule[{idx}]: Wildcard verb '*' detected.")
                risk_score += 35.0
                remediations.append("List explicit verbs (get, list, watch, create, update, delete, patch) instead of '*' wildcard.")
                
            if "*" in resources:
                findings.append(f"Rule[{idx}]: Wildcard resource '*' detected.")
                risk_score += 30.0
                remediations.append("Restrict access to specific resources (e.g. pods, services) instead of '*' wildcard.")
                
            # Rule 2: API Groups checks
            for group in api_groups:
                if not self.validate_api_group(group):
                    findings.append(f"Rule[{idx}]: Unknown API group '{group}' found.")
                    risk_score += 5.0

            # Rule 3: Impersonate/Escalate dangerous bindings
            intersect = DANGEROUS_VERBS.intersection(set(verbs))
            if intersect:
                findings.append(f"Rule[{idx}]: Dangerous RBAC privilege verbs allowed: {list(intersect)}.")
                risk_score += 45.0
                remediations.append(f"Remove capabilities {list(intersect)} from general user roles. Limit to admin-level controls.")
                
            # Rule 4: Secret extraction checks
            if "secrets" in resources:
                read_verbs = {"get", "list", "watch", "*"}
                if set(verbs).intersection(read_verbs):
                    findings.append(f"Rule[{idx}]: Read access to Kubernetes secrets permitted.")
                    risk_score += 25.0
                    remediations.append("Restrict secrets access. Utilize Kubernetes service account token volume projection instead.")

            # Rule 5: Node execute check
            if "nodes/proxy" in resources or "pods/exec" in resources:
                if "create" in verbs or "*" in verbs:
                    findings.append(f"Rule[{idx}]: Execution capability inside nodes or pods ('{resources}') permitted.")
                    risk_score += 35.0
                    remediations.append("Remove pods/exec permissions to prevent container breakout. Rely on read-only telemetry.")

        # Elevate risk if this is a ClusterRole (wider scope)
        if kind == "ClusterRole" and risk_score > 0:
            risk_score += 15.0
            findings.append("ClusterRole applied: Security risk exposure is cluster-wide.")

        risk_score = max(0.0, min(100.0, risk_score))
        if risk_score >= 65.0:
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
            "rules_audited": len(rules)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "k8s_cluster_domain": "cluster.local",
            "k8s_api_server_timeout_ms": 30000,
            "k8s_default_namespace": "default"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "kube-system.secrets.default-token", "effect": "deny"},
            {"resource": "default.pods.read", "effect": "allow"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS Kubernetes Benchmark", "NSA-CISA Kubernetes Hardening Guidance", "ISO-27001"],
            "control_ids": ["K8S-5.1.1", "K8S-5.1.5", "K8S-5.1.7", "A.12.4.1"],
            "k8s_supported_versions": ["1.28", "1.29", "1.30"]
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Verify ClusterRoleBindings do not bind default ServiceAccounts to cluster-admin.",
            "Use ServiceAccount token volume projection instead of mounting default tokens.",
            "Limit access to 'escalate' and 'bind' to cluster administrator roles only.",
            "Periodically run automated tools (e.g. kubesec) to audit configuration namespaces."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_rule_complexity": 500.0,
            "rbac_namespace_limit": 1000.0,
            "default_token_expiry_sec": 3600.0
        }


    def validate_role_binding_subject_types(self, subject: dict) -> bool:
        """Verify RBAC subjects are User, Group, or ServiceAccount."""
        kind = subject.get("kind", "")
        if kind not in ("User", "Group", "ServiceAccount"):
            return False
        name = subject.get("name", "")
        if not name or len(name) > 253:
            return False
        return True

    def validate_api_version_compliance(self, version: str) -> bool:
        """Verify API version matches standard RBAC namespaces."""
        return version in ("rbac.authorization.k8s.io/v1", "rbac.authorization.k8s.io/v1beta1")

    def generate_k8s_verbs_catalog(self) -> List[str]:
        """Return list of standard Kubernetes verbs."""
        return ["get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "use", "bind", "escalate", "impersonate"]

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Validate Kubernetes namespace naming structure."""
        if "namespace" in params:
            ns = str(params["namespace"])
            if not re.match(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", ns) or len(ns) > 63:
                return False
        return True
