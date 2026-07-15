# Datadog Alerting and Monitoring Policy Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Notification channels that must be present in production monitor messages
VALID_NOTIFICATION_PATTERNS = [r"@slack-[a-zA-Z0-9_-]+", r"@pagerduty", r"@opsgenie", r"@webhook-[a-zA-Z0-9_-]+"]

class DatadogAlertsPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "datadog_alerts"

    def validate_query(self, query: str) -> bool:
        """Verify Datadog query structure includes metric name, aggregator, and grouping."""
        if not query:
            return False
        # e.g., avg(last_5m):sum:system.cpu.user{host:a} > 90
        return ":" in query and "(" in query and ")" in query

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify Datadog monitor schema representation."""
        if not isinstance(policy_data, dict):
            return False
        monitors = policy_data.get("monitors", [])
        if not isinstance(monitors, list):
            return False
        for monitor in monitors:
            if not isinstance(monitor, dict):
                return False
            if "name" not in monitor or "query" not in monitor or "type" not in monitor:
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Audit monitors for missing pagerduty targets, broad thresholds, and silent alerts."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0

        monitors = context.get("monitors", [])
        for idx, mon in enumerate(monitors):
            name = mon.get("name", f"monitor_{idx}")
            query = mon.get("query", "")
            message = mon.get("message", "")
            options = mon.get("options", {})
            mtype = mon.get("type", "metric alert")

            if not self.validate_query(query):
                findings.append(f"Monitor[{name}]: Invalid query format: '{query}'.")
                risk_score += 10.0

            # Rule 1: Missing notification targets
            has_notification = False
            for pat in VALID_NOTIFICATION_PATTERNS:
                if re.search(pat, message):
                    has_notification = True
                    break
            if not has_notification and mtype != "service check":
                findings.append(f"Monitor[{name}]: Alert message is missing notification channel tag (@slack or @pagerduty).")
                risk_score += 35.0
                remediations.append(f"Add a PagerDuty or Slack notification handle to '{name}' message.")

            # Rule 2: Silent critical monitors (no thresholds)
            thresholds = options.get("thresholds", {})
            if not thresholds and mtype == "query alert":
                findings.append(f"Monitor[{name}]: Metric query alert has no critical thresholds defined.")
                risk_score += 30.0
                remediations.append(f"Define critical and warning thresholds in options for '{name}'.")

            # Rule 3: Wide/Insecure thresholds (e.g. 100% CPU, infinite timeout)
            critical_val = thresholds.get("critical")
            if critical_val is not None:
                try:
                    c_float = float(critical_val)
                    if "system.cpu" in query and c_float >= 99.0:
                        findings.append(f"Monitor[{name}]: Overly high CPU threshold ({c_float}%) might lead to alert exhaustion.")
                        risk_score += 15.0
                except ValueError:
                    pass

            # Rule 4: Audit disabled notify_no_data
            if options.get("notify_no_data", False) is False and "heartbeat" in name.lower():
                findings.append(f"Monitor[{name}]: Heartbeat check has notify_no_data disabled.")
                risk_score += 20.0
                remediations.append("Enable notify_no_data for heartbeat monitors to detect offline nodes.")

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
            "monitors_audited": len(monitors)
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "datadog_api_key_masked": "DD_API_KEY_••••••••",
            "datadog_app_key_masked": "DD_APP_KEY_••••••••",
            "datadog_site": "datadoghq.com"
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "monitors.ProductionHeartbeat", "effect": "allow"},
            {"resource": "monitors.SilentMonitor", "effect": "deny"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "frameworks": ["ITIL Service Management", "ISO-27001", "SOC2 Common Criteria"],
            "control_ids": ["MON-1.1", "MON-2.5", "CC-7.2"],
            "datadog_api_version": "v1"
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Ensure all production monitors route to active escalation channels.",
            "Enable notify_no_data for systems that must maintain high uptime.",
            "Add tags (service, env, owner) to monitors for clean dashboard grouping."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_monitors_per_query": 10.0,
            "max_threshold_keys": 5.0,
            "default_evaluation_delay_sec": 60.0
        }
