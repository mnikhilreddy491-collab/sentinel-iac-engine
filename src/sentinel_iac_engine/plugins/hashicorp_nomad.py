# HashiCorp Nomad Job Security Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

class NomadJobPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "hashicorp_nomad"

    def validate_driver_name(self, driver: str) -> bool:
        """Verify driver name corresponds to supported Nomad drivers."""
        return driver in ("docker", "exec", "raw_exec", "qemu", "java", "containerd")

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Nomad job configuration schema representation."""
        if not isinstance(policy_data, dict):
            return False
        job = policy_data.get("job")
        if not job or not isinstance(job, dict):
            return False
        group = job.get("group")
        if group is not None and not isinstance(group, list):
            return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit Nomad jobs for raw_exec usage, network sharing, and missing security blocks."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        job = context.get("job", {})
        job_name = job.get("name", "unnamed_job")
        groups = job.get("group", [])

        for idx, grp in enumerate(groups):
            grp_name = grp.get("name", f"group_{idx}")
            tasks = grp.get("task", [])

            for t_idx, task in enumerate(tasks):
                task_name = task.get("name", f"task_{t_idx}")
                driver = task.get("driver", "docker")
                config = task.get("config", {})
                vault = task.get("vault")

                if not self.validate_driver_name(driver):
                    findings.append(f"Job[{job_name}].Group[{grp_name}].Task[{task_name}]: Unknown execution driver '{driver}'.")
                    risk_score += 10.0

                # Rule 1: raw_exec driver checks
                if driver == "raw_exec":
                    findings.append(f"Job[{job_name}].Group[{grp_name}].Task[{task_name}]: Uses raw execution driver (raw_exec), bypassing all isolation bounds.")
                    risk_score += 50.0
                    remediations.append("Migrate the task to utilize 'docker' or 'exec' drivers to enforce container isolation.")

                # Rule 2: Host namespace sharing options
                if config:
                    if config.get("network_mode") == "host" or config.get("pid_mode") == "host":
                        findings.append(f"Job[{job_name}].Group[{grp_name}].Task[{task_name}]: Shares host execution namespace (network_mode/pid_mode set to host).")
                        risk_score += 35.0
                        remediations.append("Restrict configuration options. Do not share network namespaces with host systems.")
                    
                    if config.get("privileged", False):
                        findings.append(f"Job[{job_name}].Group[{grp_name}].Task[{task_name}]: Privileged container flag active inside configuration block.")
                        risk_score += 40.0

                # Rule 3: Missing vault integration for sensitive operations
                if "secret" in task_name.lower() or "db" in task_name.lower():
                    if not vault:
                        findings.append(f"Job[{job_name}].Group[{grp_name}].Task[{task_name}]: Processing sensitive data but Vault secret injection block is missing.")
                        risk_score += 25.0
                        remediations.append("Configure a Vault integration block inside the task definition to securely fetch secrets.")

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
            "tasks_audited": sum(len(g.get("task", [])) for g in groups)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "nomad_region": "global",
            "nomad_datacenter": "dc1",
            "nomad_vault_integration_active": True
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "job.*.group.*.task.*.driver", "effect": "allow"},
            {"resource": "job.*.group.*.task.*.raw_exec", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS Nomad Benchmark", "SOC2 Type II", "NIST SP 800-190"],
            "control_ids": ["NOMAD-2.1", "NOMAD-3.4", "AC-3"],
            "nomad_api_version": "v1"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Disable the 'raw_exec' driver at the Nomad agent configuration level.",
            "Verify all tasks utilizing Vault integrations are running with valid tokens.",
            "Check that task resources (memory, CPU) have reasonable ceilings set."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_tasks_per_group": 10.0,
            "max_groups_per_job": 50.0,
            "default_nomad_port": 4646.0
        }
