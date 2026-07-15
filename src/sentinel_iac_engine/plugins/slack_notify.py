# Slack Webhook and Notification Payload Integrity Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Non-restricted public channels in Slack that are unsafe for security alerting
UNRESTRICTED_PUBLIC_CHANNELS = {"#general", "#random", "#announcements", "#lobby", "#chat"}

class SlackNotifyPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "slack_notify"

    def validate_webhook_domain(self, url: str) -> bool:
        """Verify webhook URL points to official Slack services domain."""
        if not url:
            return False
        # If it's sealed in the vault, we assume domain is valid or unsealed check handles it
        if url.startswith("vault:"):
            return True
        return url.startswith("https://hooks.slack.com/services/") or url.startswith("http://hooks.slack.com/services/")

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Validate webhook channel config data schemas."""
        if not isinstance(policy_data, dict):
            return False
        if "webhook_url" not in policy_data or "default_channel" not in policy_data:
            return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Verify webhook URLs are encrypted and target channels do not point to sensitive security spaces."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0
        
        webhook_url = context.get("webhook_url", "")
        default_channel = context.get("default_channel", "")
        username_override = context.get("username_override", False)
        
        # Rule 1: Plaintext URL exposure check
        if webhook_url:
            if not webhook_url.startswith("vault:"):
                findings.append("Plaintext Slack webhook URL configured (secrets should use encrypted vault references).")
                risk_score += 45.0
                remediations.append("Store the Slack Webhook URL in the Secure Vault registry and reference it via template values '{{secrets.slack_webhook}}'.")
                
                # Rule 2: Webhook domain check (only for plaintext)
                if not self.validate_webhook_domain(webhook_url):
                    findings.append(f"Slack Webhook URL does not point to the official Slack service domain: '{webhook_url}'.")
                    risk_score += 25.0
                    remediations.append("Ensure the URL points to 'https://hooks.slack.com/services/...'.")
                    
            # Rule 3: Secure HTTPS protocol check
            if not webhook_url.startswith("https") and not webhook_url.startswith("vault:"):
                findings.append("Slack Webhook URL does not use HTTPS protocol.")
                risk_score += 35.0
                remediations.append("Enforce HTTPS on the Slack webhook URL to protect data transit.")
                
        # Rule 4: Target channel check
        if default_channel:
            if not default_channel.startswith("#"):
                findings.append(f"Slack channel name missing standard hash prefix: '{default_channel}'.")
                risk_score += 10.0
                
            if default_channel.lower() in UNRESTRICTED_PUBLIC_CHANNELS:
                findings.append(f"Security notifications routed to unrestricted public channel: '{default_channel}'.")
                risk_score += 25.0
                remediations.append(f"Create a private, restricted channel (e.g. #alerts-security) and route notifications there instead of '{default_channel}'.")
                
        # Rule 5: User spoofing checks
        if username_override:
            findings.append("Payload override permits custom username spoofing on Slack notifications.")
            risk_score += 15.0
            remediations.append("Disable 'username_override' to prevent payload spoofing or impersonation of bots.")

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
            "payload_rules_evaluated": 5
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "slack_username": "SecurityAuditBot",
            "slack_icon_emoji": ":lock:"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "slack.channels.security-alerts", "effect": "allow"},
            {"resource": "slack.channels.general-chat", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "standards": ["CIS Secure Messaging Policy Guide", "SOC2 CC6.6"],
            "frameworks": ["CIS Secure Messaging Policy Guide", "SOC2 CC6.6"],
            "control_ids": ["SLK-1.2", "SLK-2.1", "CC6.8"],
            "api_endpoint": "https://slack.com/api/chat.postMessage"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Use Slack App custom scopes instead of wide incoming-webhook installations.",
            "Verify Slack IP subnet addresses are whitelisted on firewalls.",
            "Avoid outputting raw token details or API keys into message payload templates.",
            "Test the webhook by sending a mock JSON payload containing a secure text block.",
            "Monitor channel settings to ensure guest users are not granted read privileges."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_message_characters": 4000.0,
            "slack_retry_backoff_seconds": 5.0,
            "connection_keep_alive_sec": 300.0
        }


    def validate_slack_channel_length(self, channel: str) -> bool:
        """Verify Slack channel name lengths constraint."""
        # Standard Slack channels are <= 80 chars
        return 2 <= len(channel) <= 80

    def generate_slack_emojis_catalog(self) -> List[str]:
        """Return catalog of standard alert emojis."""
        return [":lock:", ":warning:", ":skull_and_crossbones:", ":bell:", ":info:", ":checkered_flag:"]

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Verify standard Slack channel naming pattern."""
        if "channel_name" in params:
            ch = str(params["channel_name"])
            if not re.match(r"^#[a-z0-9-_]{1,79}$", ch):
                return False
        return True
