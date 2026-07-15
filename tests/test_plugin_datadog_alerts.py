# Unit Tests for Datadog Alerts policy validation plugin
import pytest
from sentinel_iac_engine.plugins.datadog_alerts import DatadogAlertsPolicyPlugin

def test_datadog_alerts_properties():
    plugin = DatadogAlertsPolicyPlugin()
    assert plugin.plugin_name == "datadog_alerts"
    assert plugin.get_scientific_constants()["default_evaluation_delay_sec"] == 60.0

def test_datadog_alerts_validate_query():
    plugin = DatadogAlertsPolicyPlugin()
    assert plugin.validate_query("avg(last_5m):sum:system.cpu.user{host:prod} > 90") is True
    assert plugin.validate_query("system.cpu.user") is False

def test_datadog_alerts_compliance_clean():
    plugin = DatadogAlertsPolicyPlugin()
    context = {
        "monitors": [
            {
                "name": "high_cpu",
                "query": "avg(last_5m):sum:system.cpu.user{host:prod} > 90",
                "type": "metric alert",
                "message": "CPU is too high! Notify @slack-ops-channel and @pagerduty",
                "options": {
                    "thresholds": {"critical": 95}
                }
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is True
    assert res["risk_score"] == 0.0

def test_datadog_alerts_compliance_silent_and_missing_notification():
    plugin = DatadogAlertsPolicyPlugin()
    context = {
        "monitors": [
            {
                "name": "high_cpu_silent",
                "query": "avg(last_5m):sum:system.cpu.user{host:prod} > 90",
                "type": "query alert",
                "message": "CPU is high, please check logs.",
                "options": {}
            }
        ]
    }
    res = plugin.check_plugin_compliance(context)
    assert res["compliant"] is False
    # Missing notifications (35) + Silent critical monitor / no thresholds (30) = 65
    assert res["risk_score"] == 65.0
    assert res["severity"] == "critical"
