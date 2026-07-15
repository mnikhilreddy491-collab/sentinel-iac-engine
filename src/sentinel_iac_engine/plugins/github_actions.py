# GitHub Actions Security Policy and Actions Linter
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Dangerous GitHub Actions trigger events
DANGEROUS_TRIGGERS = {"pull_request_target", "workflow_run"}

class GithubActionsPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "github_actions"

    def validate_action_ref(self, action_ref: str) -> tuple[bool, str]:
        """Verify if a GitHub Action reference is pinned by a 40-character commit SHA hash."""
        if not action_ref:
            return True, "local"
        if "@" not in action_ref:
            return False, "unpinned"
        
        name, ref = action_ref.split("@", 1)
        # Match SHA-1 40-character hexadecimal signature
        if re.match(r"^[a-fA-F0-9]{40}$", ref):
            return True, "sha_pinned"
        return False, "tag_or_branch"

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Validate GitHub Actions workflow schema structures."""
        if not isinstance(policy_data, dict):
            return False
        if "jobs" not in policy_data:
            return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit workflow for untrusted third-party actions, self-hosted runners, and write permission checks."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0
        
        # Rule 1: Trigger Event check
        on_trigger = context.get("on", {})
        triggers_list = []
        if isinstance(on_trigger, str):
            triggers_list = [on_trigger]
        elif isinstance(on_trigger, list):
            triggers_list = on_trigger
        elif isinstance(on_trigger, dict):
            triggers_list = list(on_trigger.keys())
            
        for trig in triggers_list:
            if trig in DANGEROUS_TRIGGERS:
                findings.append(f"Workflow trigger event '{trig}' is dangerous (permits repository write context under pull request branches).")
                risk_score += 40.0
                remediations.append(f"Avoid '{trig}' triggers. Use regular 'pull_request' combined with restricted actions verification.")

        # Rule 2: Token permissions check
        permissions = context.get("permissions", {})
        if permissions == "write-all":
            findings.append("Workflow has global permissions set to 'write-all'.")
            risk_score += 45.0
            remediations.append("Apply local Principle of Least Privilege token scope rules. Use 'permissions: read-all' or specify individual scopes.")
        elif isinstance(permissions, dict):
            for scope, val in permissions.items():
                if val == "write" and scope in ("contents", "id-token", "actions", "security-events"):
                    findings.append(f"Workflow grants write capability on critical scope '{scope}'.")
                    risk_score += 25.0
                    remediations.append(f"Change scope '{scope}' permission to 'read' unless writing is required (e.g. releases, OIDC).")

        # Rule 3: Jobs check
        jobs = context.get("jobs", {})
        for job_name, job_data in jobs.items():
            if not isinstance(job_data, dict):
                continue
                
            runs_on = job_data.get("runs-on", "")
            steps = job_data.get("steps", [])
            job_perms = job_data.get("permissions", {})
            
            # Sub-rule 3a: Self-hosted runner warning
            is_self_hosted = False
            if isinstance(runs_on, str) and "self-hosted" in runs_on:
                is_self_hosted = True
            elif isinstance(runs_on, list) and "self-hosted" in runs_on:
                is_self_hosted = True
                
            if is_self_hosted:
                findings.append(f"Job '{job_name}' runs on self-hosted runner: '{runs_on}'.")
                risk_score += 20.0
                remediations.append(f"For job '{job_name}', ensure ephemeral/isolated virtual machines are configured for the self-hosted runner.")
                
            # Sub-rule 3b: Job level permissions checks
            if job_perms == "write-all":
                findings.append(f"Job '{job_name}' has token permissions set to 'write-all'.")
                risk_score += 35.0
            elif isinstance(job_perms, dict):
                for scope, val in job_perms.items():
                    if val == "write" and scope in ("contents", "id-token", "actions"):
                        findings.append(f"Job '{job_name}' has write access on scope '{scope}'.")
                        risk_score += 20.0

            # Sub-rule 3c: Steps validations (action pinning & script injections)
            for idx, step in enumerate(steps):
                uses = step.get("uses", "")
                run_cmd = step.get("run", "")
                
                # Check action pinning
                if uses:
                    valid_pin, pin_type = self.validate_action_ref(uses)
                    if not valid_pin:
                        findings.append(f"Job '{job_name}' Step[{idx}] uses unpinned action '{uses}' (uses ref: {pin_type}).")
                        risk_score += 15.0
                        remediations.append(f"Pin action '{uses}' in job '{job_name}' using a 40-character commit SHA signature.")
                
                # Check shell command script injection hazard
                if run_cmd:
                    # Look for github contexts inside shell variables
                    github_context_vars = re.findall(r"\$\{\{\s*github\.[a-zA-Z_.-]+\s*\}\}", run_cmd)
                    if github_context_vars:
                        findings.append(f"Job '{job_name}' Step[{idx}] contains dynamic GitHub contexts in run shell script: {github_context_vars}.")
                        risk_score += 30.0
                        remediations.append(f"Pass GitHub context variables as environment variables in job '{job_name}' Step[{idx}] instead of interpolating them directly.")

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
            "jobs_checked": len(jobs)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "github_token_expiry_minutes": 60,
            "github_default_shell": "bash"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "github.workflows.publish-release", "effect": "allow"},
            {"resource": "github.workflows.untrusted-pr", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "standards": ["OpenSSF Scorecard", "GitHub Security Best Practices", "CIS Software Supply Chain Security Benchmark"],
            "frameworks": ["OpenSSF Scorecard", "GitHub Security Best Practices", "CIS Software Supply Chain Chain Security Benchmark"],
            "control_ids": ["Token-Permissions", "Pinned-Dependencies", "Runner-Isolation", "Supply-Chain-5.2"],
            "minimum_scorecard_score": 8.0
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Use token permissions mapping 'contents: read' for checking out repositories.",
            "Verify third-party actions are trusted and audited periodically.",
            "Prevent execution of untrusted pull requests via pull_request_target triggers.",
            "Configure branch protection rules to require status checks before merges.",
            "Utilize Dependabot to automate action SHA reference updates."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "default_workflow_timeout_minutes": 360.0,
            "max_job_concurrency": 20.0,
            "max_step_run_length_chars": 8192.0
        }


    def validate_runner_tags(self, tags: list) -> bool:
        """Check if runner tags are valid and secure."""
        if not isinstance(tags, list):
            return False
        # Prevent completely open tags
        for t in tags:
            if not t or len(t) > 63 or not re.match(r"^[a-zA-Z0-9-_]+$", t):
                return False
        return True

    def validate_concurrency_group(self, group: str) -> bool:
        """Check if concurrency group syntax matches requirements."""
        if not group:
            return False
        return len(group) <= 128

    def generate_github_context_variables(self) -> List[str]:
        """Return standard GitHub Actions context variables catalogue."""
        return [
            "github.actor", "github.repository", "github.sha", "github.ref", 
            "github.head_ref", "github.base_ref", "github.event_name", 
            "github.workspace", "github.action", "github.run_id"
        ]

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Verify standard GitHub owner/repo names."""
        if "repository" in params:
            repo = str(params["repository"])
            if not re.match(r"^[a-zA-Z0-9-._]+/[a-zA-Z0-9-._]+$", repo):
                return False
        return True
