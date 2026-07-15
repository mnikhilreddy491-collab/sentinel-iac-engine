# Docker Security Compliance Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

class DockerSecurityPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "docker_security"

    def validate_volume_format(self, volume: str) -> bool:
        """Validate standard Docker volume mounting formats host:container[:mode]."""
        if not volume:
            return False
        parts = volume.split(":")
        if len(parts) < 2:
            return False
        # Must be absolute paths
        host_path = parts[0]
        container_path = parts[1]
        return host_path.startswith("/") or container_path.startswith("/")

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Docker Compose configurations schema."""
        if not isinstance(policy_data, dict):
            return False
        services = policy_data.get("services", {})
        if not isinstance(services, dict):
            return False
        for svc_name, svc_conf in services.items():
            if not isinstance(svc_conf, dict):
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Perform host/privilege container audits on services."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        services = context.get("services", {})
        for name, conf in services.items():
            privileged = conf.get("privileged", False)
            user = conf.get("user")
            security_opts = conf.get("security_opt", [])
            volumes = conf.get("volumes", [])
            network_mode = conf.get("network_mode", "")

            # Rule 1: Privileged container detection
            if privileged:
                findings.append(f"Service[{name}]: Runs in privileged mode, granting complete host access.")
                risk_score += 45.0
                remediations.append(f"Remove 'privileged: true' from service '{name}'.")

            # Rule 2: Host socket mounts (Docker socket)
            for vol in volumes:
                if not self.validate_volume_format(vol):
                    findings.append(f"Service[{name}]: Invalid volume mapping expression: '{vol}'.")
                    risk_score += 5.0
                if "docker.sock" in vol:
                    findings.append(f"Service[{name}]: Exposes the host Docker daemon socket directly.")
                    risk_score += 40.0
                    remediations.append("Avoid mounting docker.sock. Utilize Docker API proxy services with RBAC rules.")

            # Rule 3: Disabled security profiles
            for opt in security_opts:
                if "seccomp:unconfined" in opt or "apparmor:unconfined" in opt:
                    findings.append(f"Service[{name}]: Security sandbox profile '{opt}' disabled.")
                    risk_score += 25.0
                    remediations.append("Restore default Docker seccomp and apparmor profiles.")

            # Rule 4: Host network exposure
            if network_mode.lower() == "host":
                findings.append(f"Service[{name}]: Configured with network_mode set to host.")
                risk_score += 20.0
                remediations.append("Restrict network mappings. Utilize customized bridge network namespaces.")

            # Rule 5: Root user execution
            if user is None or user == "root" or user == "0" or user == "0:0":
                findings.append(f"Service[{name}]: Runs implicitly or explicitly as root user.")
                risk_score += 15.0
                remediations.append(f"Assign a non-root user (e.g. user: '1000:1000') in service '{name}'.")

        # Risk scoring bounds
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
            "services_audited": len(services)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "docker_daemon_log_driver": "json-file",
            "docker_max_log_files": 5,
            "docker_log_max_size_mb": 10
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "services.*.volumes", "effect": "allow"},
            {"resource": "services.*.privileged", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS Docker Benchmark", "OWASP Container Security", "NIST SP 800-190"],
            "control_ids": ["DOCKER-4.1", "DOCKER-5.2", "DOCKER-5.31", "PR-1"],
            "docker_api_version": "1.41"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Never expose the Docker daemon socket /var/run/docker.sock to untrusted containers.",
            "Run containers with the read-only root filesystem flag active (--read-only).",
            "Keep the container runtime up to date to remediate host kernel escapes."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_concurrent_containers": 100.0,
            "default_memory_limit_mb": 512.0,
            "max_volume_count": 10.0
        }
