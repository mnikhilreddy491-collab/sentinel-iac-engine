# Sentinel Compliance Plugins
from sentinel_iac_engine.plugins.base import BasePolicyPlugin
from sentinel_iac_engine.plugins.auth0_rules import Auth0RulesPolicyPlugin
from sentinel_iac_engine.plugins.aws_iam import AwsIamPolicyPlugin
from sentinel_iac_engine.plugins.azure_rbac import AzureRbacPolicyPlugin
from sentinel_iac_engine.plugins.cloudflare_waf import CloudflareWafPolicyPlugin
from sentinel_iac_engine.plugins.datadog_alerts import DatadogAlertsPolicyPlugin
from sentinel_iac_engine.plugins.docker_security import DockerSecurityPolicyPlugin
from sentinel_iac_engine.plugins.gcp_iam import GcpIamPolicyPlugin
from sentinel_iac_engine.plugins.github_actions import GithubActionsPolicyPlugin
from sentinel_iac_engine.plugins.hashicorp_nomad import NomadJobPolicyPlugin
from sentinel_iac_engine.plugins.istio_authorization import IstioAuthorizationPolicyPlugin
from sentinel_iac_engine.plugins.jenkins_pipelines import JenkinsPipelinesPolicyPlugin
from sentinel_iac_engine.plugins.k8s_rbac import K8sRbacPolicyPlugin
from sentinel_iac_engine.plugins.keycloak_client import KeycloakClientPolicyPlugin
from sentinel_iac_engine.plugins.mysql_grants import MySqlGrantsPolicyPlugin
from sentinel_iac_engine.plugins.nginx_ingress import NginxIngressPolicyPlugin
from sentinel_iac_engine.plugins.okta_auth import OktaAuthPolicyPlugin
from sentinel_iac_engine.plugins.postgres_db import PostgresDbPolicyPlugin
from sentinel_iac_engine.plugins.redis_acls import RedisAclsPolicyPlugin
from sentinel_iac_engine.plugins.slack_notify import SlackNotifyPolicyPlugin
from sentinel_iac_engine.plugins.vault_secrets import VaultSecretsPolicyPlugin
from sentinel_iac_engine.plugins.snowflake_policies import SnowflakePoliciesPlugin
from sentinel_iac_engine.plugins.aws_kms_rotation import AwsKmsRotationPlugin
from sentinel_iac_engine.plugins.terraform_security import TerraformSecurityPlugin

PLUGINS_MAP = {
    "auth0_rules": Auth0RulesPolicyPlugin(),
    "aws_iam": AwsIamPolicyPlugin(),
    "azure_rbac": AzureRbacPolicyPlugin(),
    "cloudflare_waf": CloudflareWafPolicyPlugin(),
    "datadog_alerts": DatadogAlertsPolicyPlugin(),
    "docker_security": DockerSecurityPolicyPlugin(),
    "gcp_iam": GcpIamPolicyPlugin(),
    "github_actions": GithubActionsPolicyPlugin(),
    "hashicorp_nomad": NomadJobPolicyPlugin(),
    "istio_authorization": IstioAuthorizationPolicyPlugin(),
    "jenkins_pipelines": JenkinsPipelinesPolicyPlugin(),
    "k8s_rbac": K8sRbacPolicyPlugin(),
    "keycloak_client": KeycloakClientPolicyPlugin(),
    "mysql_grants": MySqlGrantsPolicyPlugin(),
    "nginx_ingress": NginxIngressPolicyPlugin(),
    "okta_auth": OktaAuthPolicyPlugin(),
    "postgres_db": PostgresDbPolicyPlugin(),
    "redis_acls": RedisAclsPolicyPlugin(),
    "slack_notify": SlackNotifyPolicyPlugin(),
    "vault_secrets": VaultSecretsPolicyPlugin(),
    "snowflake_policies": SnowflakePoliciesPlugin(),
    "aws_kms_rotation": AwsKmsRotationPlugin(),
    "terraform_security": TerraformSecurityPlugin()
}
