# Jenkins Declarative Pipeline Security Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Sensitive terms indicative of credentials in scripts
SENSITIVE_KEYWORDS = {"password", "secret", "privatekey", "api_token", "passwd"}

class JenkinsPipelinesPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "jenkins_pipelines"

    def validate_pipeline_structure(self, content: str) -> bool:
        """Check if content resembles a declarative or scripted Jenkinsfile."""
        if not content:
            return False
        return "pipeline" in content or "node" in content or "stages" in content

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Jenkins pipelines configuration schema."""
        if not isinstance(policy_data, dict):
            return False
        pipelines = policy_data.get("pipelines", [])
        if not isinstance(pipelines, list):
            return False
        for pipe in pipelines:
            if not isinstance(pipe, dict):
                return False
            if "name" not in pipe or "content" not in pipe:
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit Jenkinsfiles for sandbox configuration, leaks, and script controls."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        pipelines = context.get("pipelines", [])
        for idx, pipe in enumerate(pipelines):
            name = pipe.get("name", f"pipeline_{idx}")
            content = pipe.get("content", "")
            use_sandbox = pipe.get("sandbox", True)

            if not self.validate_pipeline_structure(content):
                findings.append(f"Pipeline[{name}]: File does not contain standard Jenkinsfile block structures.")
                risk_score += 10.0

            # Rule 1: Sandbox override checks
            if not use_sandbox or re.search(r"sandbox\s+false", content):
                findings.append(f"Pipeline[{name}]: Script security sandbox explicitly disabled.")
                risk_score += 45.0
                remediations.append(f"Enable script security sandbox mode for pipeline '{name}'.")

            # Rule 2: Shell script variable injections
            # Looks for shell invocation with python/bash variables injected directly via double quotes string interpolation
            if re.search(r"sh\s+[\"'].*\$\{.*\}[\"']", content):
                findings.append(f"Pipeline[{name}]: Command injection vulnerability found via direct string interpolation inside shell step.")
                risk_score += 35.0
                remediations.append("Utilize env.VARIABLE references or define parameter mappings inside script blocks.")

            # Rule 3: Credential leakage in console log
            if re.search(r"echo\s+[\"']?.*\$(env\.)?[a-zA-Z0-9_-]*(password|secret|key).*", content, re.IGNORECASE):
                findings.append(f"Pipeline[{name}]: Sensitive environment variables printed to stdout/console logs.")
                risk_score += 30.0
                remediations.append("Use the 'withCredentials' binding helper to mask variables from console output.")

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
            "pipelines_audited": len(pipelines)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "jenkins_controller_url": "https://jenkins.company.local",
            "jenkins_credentials_id": "global-service-account",
            "jenkins_default_agent_label": "docker-runner"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "pipelines.ProdReleasePipeline", "effect": "allow"},
            {"resource": "pipelines.*.disable_sandbox", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["OWASP Top 10", "DevSecOps Hardening Standard", "CIS Jenkins Benchmark"],
            "control_ids": ["JENKINS-2.2", "JENKINS-4.1", "AC-3"],
            "jenkins_recommended_version": "2.440"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Always utilize 'withCredentials' blocks instead of hardcoded strings or raw env printing.",
            "Limit script approvals to verified systems administrators.",
            "Run agents in isolated container environments rather than host systems."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_pipeline_size_kb": 500.0,
            "default_exec_timeout_min": 60.0,
            "max_stages_count": 30.0
        }
