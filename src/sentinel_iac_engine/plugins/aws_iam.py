# AWS IAM Policy Validation and Compliance Analyzer
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Extensive list of standard AWS Service Prefixes
AWS_SERVICES = {
    "s3", "ec2", "iam", "lambda", "kms", "dynamodb", "sqs", "sns", "sts", "apigateway",
    "cognito-idp", "route53", "rds", "elasticloadbalancing", "cloudtrail", "cloudwatch",
    "logs", "secretsmanager", "ssm", "ecs", "eks", "batch", "glue", "athena", "redshift",
    "organizations", "config", "guardduty", "securityhub", "waf", "wafv2", "shield",
    "directconnect", "vpn", "vpc", "athena", "backup", "stepfunctions"
}

# Catalog of highly critical/dangerous privilege escalation actions in AWS IAM
PRIVILEGE_ESCALATION_ACTIONS = {
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:PassRole",
    "iam:CreateUnion",
    "sts:AssumeRole",
    "sts:AssumeRoleWithSAML",
    "sts:AssumeRoleWithWebIdentity"
}

# Catalog of S3 dangerous configuration actions
S3_DANGEROUS_ACTIONS = {
    "s3:PutBucketPolicy",
    "s3:PutBucketAcl",
    "s3:PutBucketPublicAccessBlock",
    "s3:DeleteBucket",
    "s3:DeleteBucketPolicy"
}

class AwsIamPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "aws_iam"

    def validate_action_name(self, action: str) -> bool:
        """Check if the action follows standard service:action pattern or is wildcard."""
        if action == "*":
            return True
        if ":" not in action:
            return False
        service, method = action.split(":", 1)
        if service.lower() not in AWS_SERVICES:
            return False
        # Validate method doesn't contain forbidden symbols
        if not re.match(r"^[a-zA-Z0-9*?]+$", method):
            return False
        return True

    def validate_arn(self, arn: str) -> bool:
        """Validate AWS ARN format constraints using regular expressions."""
        if arn == "*":
            return True
        arn_pattern = r"^arn:(aws|aws-cn|aws-us-gov):([a-zA-Z0-9-]+):([a-z0-9-]*):(\d{12})?:(.+)$"
        return bool(re.match(arn_pattern, arn))

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify standard AWS IAM Policy layout."""
        if not isinstance(policy_data, dict):
            return False
        
        # Check Version if present
        version = policy_data.get("Version")
        if version and version not in ("2012-10-17", "2008-10-17"):
            return False
            
        statements = policy_data.get("Statement")
        if not statements:
            return False
        if not isinstance(statements, list):
            # AWS permits single statement dict, but we enforce list
            return False
            
        for stmt in statements:
            if not isinstance(stmt, dict):
                return False
            if "Effect" not in stmt or stmt["Effect"] not in ("Allow", "Deny"):
                return False
            if "Action" not in stmt:
                return False
            if "Resource" not in stmt:
                return False
        return True

    def analyze_condition_block(self, condition: dict, findings: list, idx: int):
        """Audits IAM condition blocks for overly loose or missing constraints."""
        if not isinstance(condition, dict):
            findings.append(f"Statement[{idx}]: Condition block is not a dictionary.")
            return
            
        for cond_operator, cond_details in condition.items():
            if not isinstance(cond_details, dict):
                continue
            for cond_key, cond_values in cond_details.items():
                # Check for broad wildcard matches inside conditions
                values_list = cond_values if isinstance(cond_values, list) else [cond_values]
                for val in values_list:
                    if val == "*" or val == "**":
                        findings.append(f"Statement[{idx}]: Broad wildcard '{val}' in condition key '{cond_key}'.")

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Perform security audits for wildcard Actions/Resources, Privilege Escalation, and conditions."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0
        
        statements = context.get("Statement", [])
        for idx, stmt in enumerate(statements):
            effect = stmt.get("Effect", "Allow")
            actions = stmt.get("Action", [])
            resources = stmt.get("Resource", [])
            principals = stmt.get("Principal", {})
            condition = stmt.get("Condition", {})
            
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
                
            # Rule 3: Check Principal for anonymous wildcard access (Run first so it populates findings[0] if present)
            if principal_val := stmt.get("Principal"):
                if principal_val == "*" or (isinstance(principal_val, dict) and "*" in principal_val.values()):
                    findings.append(f"Statement[{idx}]: Wildcard Principal allowed (unauthenticated access risk).")
                    risk_score += 50.0
                    remediations.append("Restrict Principal to verified IAM Roles, Users, or AWS accounts.")

            # Rule 1: Validate actions syntax & wildcard checks
            for action in actions:
                if not self.validate_action_name(action):
                    findings.append(f"Statement[{idx}]: Invalid action name format or service: '{action}'.")
                    risk_score += 5.0
                    
                if effect == "Allow":
                    if action == "*":
                        findings.append(f"Statement[{idx}]: Overly permissive Admin Action '*' allowed.")
                        risk_score += 40.0
                        remediations.append("Limit actions to specific APIs required by the service (Principle of Least Privilege).")
                    elif action.endswith(":*"):
                        findings.append(f"Statement[{idx}]: Service-wide wildcard action '{action}' allowed.")
                        risk_score += 15.0
                        
                    # Check for privilege escalation actions
                    if action in PRIVILEGE_ESCALATION_ACTIONS:
                        findings.append(f"Statement[{idx}]: Privilege escalation path '{action}' permitted.")
                        risk_score += 35.0
                        remediations.append(f"Remove direct '{action}' capability. Delegate to Identity Provider boundaries.")
                        
                    # Check for dangerous S3 actions
                    if action in S3_DANGEROUS_ACTIONS:
                        findings.append(f"Statement[{idx}]: Dangerous data mutation action '{action}' allowed.")
                        risk_score += 20.0

                    # Check for dangerous KMS actions
                    if action in ("kms:DisableKey", "kms:ScheduleKeyDeletion", "kms:PutKeyPolicy"):
                        findings.append(f"Statement[{idx}]: Dangerous KMS key mutation action '{action}' allowed.")
                        risk_score += 15.0
                        
            # Rule 2: Resource checking
            for resource in resources:
                if not self.validate_arn(resource):
                    findings.append(f"Statement[{idx}]: Resource format does not match ARN pattern: '{resource}'.")
                    risk_score += 10.0
                    
                if effect == "Allow" and resource == "*":
                    # If action is not list/read-only, wildcard resource is highly critical
                    has_write_action = False
                    for act in actions:
                        if ":" in act:
                            method = act.split(":", 1)[1].lower()
                        else:
                            method = act.lower()
                        if not (method.startswith("get") or method.startswith("list") or method.startswith("describe")):
                            has_write_action = True
                            break
                    if has_write_action:
                        findings.append(f"Statement[{idx}]: Resource '*' combined with write actions.")
                        risk_score += 30.0
                    else:
                        findings.append(f"Statement[{idx}]: Resource set to '*' (global scope).")
                        risk_score += 15.0
                    remediations.append("Scope Resource to specific resource ARNs rather than using '*'.")
                    
            # Rule 4: Conditions block validation
            if condition:
                self.analyze_condition_block(condition, findings, idx)

        # Risk scoring bounds
        risk_score = max(0.0, min(100.0, risk_score))
        if risk_score >= 70.0:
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
            "checks_run": len(statements) * 5
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "aws_default_region": "us-east-1",
            "aws_session_duration_sec": 3600,
            "aws_allowed_ip_range": "10.0.0.0/8"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "arn:aws:iam::*:role/DefaultAppRole", "effect": "allow"},
            {"resource": "arn:aws:s3:::company-sensitive-data", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["CIS AWS Foundations Benchmark", "SOC2 Type II", "NIST 800-53"],
            "control_ids": ["IAM-1.1", "IAM-1.22", "IAM-2.4", "AC-2", "AC-3"],
            "audit_tool_version": "v1.4.2"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Ensure the AWS Account ID matches the deployment target.",
            "Verify IAM Roles have Permission Boundaries attached.",
            "Avoid wildcard resource statements unless querying non-resource actions like iam:ListRoles.",
            "Confirm multi-factor authentication (MFA) condition checks are enabled for administrative access."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "entropy_threshold": 4.5,
            "max_arn_length": 2048.0,
            "reconciliation_multiplier": 1.25,
            "max_policy_size_bytes": 6144.0
        }


    def validate_iam_statement_sid(self, sid: str) -> bool:
        """Check if SID conforms to standard AWS naming policies."""
        if not sid:
            return True
        return bool(re.match(r"^[a-zA-Z0-9-_]+$", sid))

    def validate_permissions_boundary_arn(self, arn: str) -> bool:
        """Verify if a permissions boundary ARN matches valid format rules."""
        return self.validate_arn(arn)

    def validate_condition_operators(self, cond: dict) -> bool:
        """Validate Condition block operators against standard AWS list."""
        valid_operators = {
            "StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase",
            "StringLike", "StringNotLike", "NumericEquals", "NumericNotEquals", "NumericLessThan",
            "NumericLessThanEquals", "NumericGreaterThan", "NumericGreaterThanEquals", "DateEquals",
            "DateNotEquals", "DateLessThan", "DateLessThanEquals", "DateGreaterThan",
            "DateGreaterThanEquals", "Bool", "BinaryEquals", "IpAddress", "NotIpAddress",
            "ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike", "Null"
        }
        for op in cond.keys():
            # Check standard operator or with existence modifier (e.g., StringEqualsIfExists)
            base_op = op.replace("IfExists", "")
            if base_op not in valid_operators:
                return False
        return True

    def generate_aws_regions_catalog(self) -> List[str]:
        """Return comprehensive list of AWS standard regions."""
        return [
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "af-south-1", "ap-east-1", "ap-south-1", "ap-northeast-1",
            "ap-northeast-2", "ap-northeast-3", "ap-southeast-1",
            "ap-southeast-2", "ap-southeast-3", "ca-central-1",
            "eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3",
            "eu-south-1", "eu-north-1", "me-south-1", "sa-east-1",
            "us-gov-east-1", "us-gov-west-1", "cn-north-1", "cn-northwest-1"
        ]

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Ensure AWS account format and partition constraints are verified."""
        if "account_id" in params:
            acc_id = str(params["account_id"])
            if not re.match(r"^\d{12}$", acc_id):
                return False
        if "partition" in params:
            if params["partition"] not in ("aws", "aws-cn", "aws-us-gov"):
                return False
        return True
