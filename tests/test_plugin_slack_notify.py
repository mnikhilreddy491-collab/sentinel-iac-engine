# Comprehensive Unit Tests for Slack webhook configuration plugin
import pytest
from sentinel_iac_engine.plugins.slack_notify import SlackNotifyPolicyPlugin

def test_slack_notify_properties():
    plugin = SlackNotifyPolicyPlugin()
    assert plugin.plugin_name == "slack_notify"
    assert "max_message_characters" in plugin.get_scientific_constants()
    
    meta = plugin.get_compliance_metadata()
    assert "CIS Secure Messaging Policy Guide" in meta["frameworks"]
    assert "SLK-1.2" in meta["control_ids"]
    
    assert len(plugin.get_troubleshooting_tips()) > 0

def test_slack_notify_validate_webhook_domain():
    plugin = SlackNotifyPolicyPlugin()
    assert plugin.validate_webhook_domain("https://hooks.slack.com/services/T123/B123/X123") is True
    assert plugin.validate_webhook_domain("vault:sealed:my_webhook") is True
    assert plugin.validate_webhook_domain("https://untrusted-domain.com/services") is False
    assert plugin.validate_webhook_domain("") is False

def test_slack_notify_validate_schema_valid():
    plugin = SlackNotifyPolicyPlugin()
    valid_data = {
        "webhook_url": "https://hooks.slack.com/services/123",
        "default_channel": "#security"
    }
    assert plugin.validate_policy_schema(valid_data) is True

def test_slack_notify_validate_schema_invalid():
    plugin = SlackNotifyPolicyPlugin()
    assert plugin.validate_policy_schema("not_a_dict") is False
    assert plugin.validate_policy_schema({"default_channel": "#security"}) is False # Missing webhook_url
    assert plugin.validate_policy_schema({"webhook_url": "https://hooks.slack.com"}) is False # Missing default_channel

def test_slack_notify_check_compliance_clean():
    plugin = SlackNotifyPolicyPlugin()
    context = {
        "webhook_url": "vault:sealed:slack_webhook_hash_xyz",
        "default_channel": "#alerts-critical",
        "username_override": False
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0
    assert len(res["findings"]) == 0
    assert len(res["remediations"]) == 0

def test_slack_notify_check_compliance_plaintext_webhooks():
    plugin = SlackNotifyPolicyPlugin()
    
    # Standard Plaintext webhook
    context1 = {
        "webhook_url": "https://hooks.slack.com/services/T000/B000/XXXX",
        "default_channel": "#alerts-critical"
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 45.0
    assert "Plaintext Slack webhook URL configured" in res1["findings"][0]
    
    # Untrusted domain plaintext webhook
    context2 = {
        "webhook_url": "https://untrusted-site.com/webhook",
        "default_channel": "#alerts-critical"
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    # Plaintext webhook (45) + Untrusted domain (25) = 70
    assert res2["risk_score"] == 70.0
    assert "does not point to the official Slack service domain" in res2["findings"][1]

def test_slack_notify_check_compliance_insecure_protocols():
    plugin = SlackNotifyPolicyPlugin()
    context = {
        "webhook_url": "http://hooks.slack.com/services/T000",
        "default_channel": "#alerts-critical"
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Plaintext webhook (45) + Insecure HTTP (35) = 80
    assert res["risk_score"] == 80.0
    assert res["severity"] == "critical"
    assert "does not use HTTPS protocol" in res["findings"][1]

def test_slack_notify_check_compliance_channel_routing():
    plugin = SlackNotifyPolicyPlugin()
    
    # Unrestricted public channel
    context1 = {
        "webhook_url": "vault:sealed:abc",
        "default_channel": "#general"
    }
    res1 = plugin.check_plugin_compliance(context1)
    assert res1["compliant"] is False
    assert res1["risk_score"] == 25.0
    assert "routed to unrestricted public channel" in res1["findings"][0]
    
    # Channel name missing hash prefix
    context2 = {
        "webhook_url": "vault:sealed:abc",
        "default_channel": "alerts-security"
    }
    res2 = plugin.check_plugin_compliance(context2)
    assert res2["compliant"] is False
    assert res2["risk_score"] == 10.0
    assert "missing standard hash prefix" in res2["findings"][0]

def test_slack_notify_check_compliance_username_spoofing():
    plugin = SlackNotifyPolicyPlugin()
    context = {
        "webhook_url": "vault:sealed:abc",
        "default_channel": "#alerts-critical",
        "username_override": True
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert res["risk_score"] == 15.0
    assert "username spoofing" in res["findings"][0]

def test_slack_notify_validate_domain_parameters():
    plugin = SlackNotifyPolicyPlugin()
    assert plugin.validate_domain_parameters({"channel_name": "#alerts-prod"}) is True
    assert plugin.validate_domain_parameters({"channel_name": "#security-events_list-1"}) is True
    assert plugin.validate_domain_parameters({"channel_name": "no-leading-hash"}) is False
    assert plugin.validate_domain_parameters({"channel_name": "#CAPS-NOT-ALLOWED"}) is False
    assert plugin.validate_domain_parameters({"channel_name": "#channel-name-exceeding-eighty-characters-limit-which-is-explicitly-blocked-by-pattern"}) is False
    assert plugin.validate_domain_parameters({"other": "value"}) is True

def test_slack_notify_extra_fuzz_channels():
    plugin = SlackNotifyPolicyPlugin()
    for i in range(25):
        context = {
            "webhook_url": "vault:sealed:abc",
            "default_channel": f"#sec-alerts-{i}",
            "username_override": False
        }
        res = plugin.check_plugin_compliance(context)
        assert res["compliant"] is True
        assert res["risk_score"] == 0.0

def test_slack_notify_extra_lobby_channel_alerts():
    plugin = SlackNotifyPolicyPlugin()
    context = {
        "webhook_url": "vault:sealed:abc",
        "default_channel": "#lobby"
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    assert "routed to unrestricted public channel" in res["findings"][0]
