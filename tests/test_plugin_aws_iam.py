# Comprehensive Unit Tests for AWS IAM policy validation plugin
import pytest
from sentinel_iac_engine.plugins.aws_iam import AwsIamPolicyPlugin

def test_aws_iam_plugin_properties():
    plugin = AwsIamPolicyPlugin()
    assert plugin.plugin_name == "aws_iam"
    constants = plugin.get_scientific_constants()
    assert "entropy_threshold" in constants
    assert constants["max_arn_length"] == 2048.0
    
    meta = plugin.get_compliance_metadata()
    assert "CIS AWS Foundations Benchmark" in meta["frameworks"]
    assert "IAM-1.1" in meta["control_ids"]
    
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_aws_iam_validate_action_name_format():
    plugin = AwsIamPolicyPlugin()
    # Valid formats
    assert plugin.validate_action_name("s3:GetObject") is True
    assert plugin.validate_action_name("ec2:DescribeInstances") is True
    assert plugin.validate_action_name("iam:*") is True
    assert plugin.validate_action_name("*") is True
    assert plugin.validate_action_name("dynamodb:BatchGet*") is True
    
    # Invalid formats
    assert plugin.validate_action_name("invalid_action_no_colon") is False
    assert plugin.validate_action_name("unknownservice:ActionName") is False
    assert plugin.validate_action_name("s3:GetObject!") is False  # Forbidden symbol
    assert plugin.validate_action_name(":") is False

def test_aws_iam_validate_arn_format():
    plugin = AwsIamPolicyPlugin()
    # Valid ARNs
    assert plugin.validate_arn("*") is True
    assert plugin.validate_arn("arn:aws:s3:::my-bucket") is True
    assert plugin.validate_arn("arn:aws:ec2:us-east-1:123456789012:instance/i-123456") is True
    assert plugin.validate_arn("arn:aws-us-gov:iam::123456789012:role/GovRole") is True
    
    # Invalid ARNs
    assert plugin.validate_arn("arn:aws:invalid") is False
    assert plugin.validate_arn("just_a_string") is False
    assert plugin.validate_arn("arn:aws:s3:us-east-1:123:bucket") is False # Account ID is not 12 digits

def test_aws_iam_validate_schema_valid():
    plugin = AwsIamPolicyPlugin()
    valid_data1 = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::bucket-name/*"
            }
        ]
    }
    valid_data2 = {
        "Statement": [
            {
                "Effect": "Deny",
                "Action": ["ec2:TerminateInstances", "ec2:StopInstances"],
                "Resource": "*"
            }
        ]
    }
    assert plugin.validate_policy_schema(valid_data1) is True
    assert plugin.validate_policy_schema(valid_data2) is True

def test_aws_iam_validate_schema_invalid():
    plugin = AwsIamPolicyPlugin()
    # Invalid cases
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"Statement": "not_a_list"}) is False
    assert plugin.validate_policy_schema({"Statement": [{"Effect": "Allow"}]}) is False # Missing Action/Resource
    assert plugin.validate_policy_schema({"Version": "2000-01-01", "Statement": []}) is False # Invalid version and empty statement

def test_aws_iam_check_compliance_clean():
    plugin = AwsIamPolicyPlugin()
    context = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::mybucket/data"]
            },
            {
                "Effect": "Deny",
                "Action": ["iam:CreateAccessKey"],
                "Resource": ["*"]
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0
    assert len(res["findings"]) == 0
    assert len(res["remediations"]) == 0

def test_aws_iam_check_compliance_wildcards():
    plugin = AwsIamPolicyPlugin()
    
    # Global wildcard Allow Action
    context1 = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "*",
                "Resource": "arn:aws:s3:::mybucket/data"
            }
        ]
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 40.0
    assert "Overly permissive Admin Action" in res1["findings"][0]
    
    # Wildcard Resource
    context2 = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*"
            }
        ]
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert res2["risk_score"] == 15.0
    assert "Resource set to '*'" in res2["findings"][0]

def test_aws_iam_check_compliance_privilege_escalation():
    plugin = AwsIamPolicyPlugin()
    context = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:CreateAccessKey", "iam:AttachUserPolicy"],
                "Resource": "*"
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Wildcard resource with write action (30) + 2 Privilege Escalation actions (35 + 35) = 100 maxed
    assert res["risk_score"] == 100.0
    assert res["severity"] == "critical"
    assert len(res["remediations"]) > 0

def test_aws_iam_check_compliance_conditions():
    plugin = AwsIamPolicyPlugin()
    context = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::mybucket/*",
                "Condition": {
                    "StringEquals": {
                        "aws:PrincipalOrgID": "*"
                    }
                }
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    # The condition has a wildcard which is flagged
    assert "Broad wildcard '*' in condition key" in res["findings"][0]

def test_aws_iam_validate_domain_parameters():
    plugin = AwsIamPolicyPlugin()
    assert plugin.validate_domain_parameters({"account_id": "123456789012", "partition": "aws"}) is True
    assert plugin.validate_domain_parameters({"account_id": "invalid_acc"}) is False
    assert plugin.validate_domain_parameters({"account_id": "12345678901"}) is False # 11 digits
    assert plugin.validate_domain_parameters({"partition": "invalid_partition"}) is False
    assert plugin.validate_domain_parameters({"other": "value"}) is True

def test_aws_iam_extra_fuzz_compliance_statements():
    plugin = AwsIamPolicyPlugin()
    # 50 random statements evaluation
    statements = []
    for i in range(50):
        statements.append({
            "Effect": "Allow" if i % 2 == 0 else "Deny",
            "Action": f"s3:GetObject{i}",
            "Resource": f"arn:aws:s3:::bucket-{i}/*"
        })
    res = plugin.check_plugin_compliance({"Statement": statements})
    # Syntactically clean -> compliant
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_aws_iam_extra_dangerous_kms_policies():
    plugin = AwsIamPolicyPlugin()
    context = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kms:DisableKey", "kms:ScheduleKeyDeletion"],
                "Resource": "*"
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Wildcard resource with write action (30) + KMS actions = score elevated
    assert res["risk_score"] > 30.0

def test_aws_iam_extra_invalid_principals():
    plugin = AwsIamPolicyPlugin()
    context = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Resource": "*",
                "Principal": {"AWS": "*"} # Wildcard principal
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert "Wildcard Principal allowed" in res["findings"][0]
