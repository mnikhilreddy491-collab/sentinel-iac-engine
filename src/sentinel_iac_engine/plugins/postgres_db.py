# PostgreSQL Database Security and SSL Configuration Auditor
import re
from typing import Dict, Any, List
from sentinel_iac_engine.plugins.base import BasePolicyPlugin

# Acceptable SSL Mode parameters for PostgreSQL connections
VALID_SSL_MODES = {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}

# Default PostgreSQL port
DEFAULT_PG_PORT = 5432

class PostgresDbPolicyPlugin(BasePolicyPlugin):
    @property
    def plugin_name(self) -> str:
        return "postgres_db"

    def validate_ssl_mode(self, sslmode: str) -> bool:
        """Check if sslmode matches standard PostgreSQL parameters."""
        return sslmode.lower() in VALID_SSL_MODES

    def validate_policy_schema(self, policy_data: dict) -> bool:
        """Verify database connection configs and rules."""
        if not isinstance(policy_data, dict):
            return False
        required_fields = ["host", "port", "user", "sslmode"]
        for f in required_fields:
            if f not in policy_data:
                return False
        return True

    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        """Ensure SSL mode is strict, port is non-standard, and root/postgres users are protected."""
        findings = []
        remediations = []
        severity = "info"
        risk_score = 0.0
        
        host = context.get("host", "")
        port = context.get("port", DEFAULT_PG_PORT)
        user = context.get("user", "")
        sslmode = context.get("sslmode", "disable")
        connect_timeout = context.get("connect_timeout", 0)
        
        # Rule 1: SSL configurations check
        if not self.validate_ssl_mode(sslmode):
            findings.append(f"Invalid sslmode value: '{sslmode}'.")
            risk_score += 10.0
        elif sslmode in ("disable", "allow", "prefer"):
            findings.append(f"Insecure SSL mode '{sslmode}' in database connection string.")
            risk_score += 45.0
            remediations.append("Upgrade SSL mode to 'require', 'verify-ca', or 'verify-full' to prevent intercept attacks.")
            
        # Rule 2: Superuser connections check
        superuser_names = {"postgres", "root", "admin", "superuser", "sa"}
        if user.lower() in superuser_names:
            findings.append(f"Direct connection configured using superuser account: '{user}'.")
            risk_score += 35.0
            remediations.append("Create non-privileged database application users with specific CRUD grants. Never connect as root/postgres.")
            
        # Rule 3: Database port check
        try:
            port_val = int(port)
            if port_val == DEFAULT_PG_PORT:
                findings.append(f"Postgres database configured on default port {DEFAULT_PG_PORT}.")
                risk_score += 10.0
                remediations.append("Obfuscate the PostgreSQL port by binding the server to a custom non-default port (e.g. 5439).")
            elif port_val <= 0 or port_val > 65535:
                findings.append(f"Invalid connection port parameter: {port_val}.")
                risk_score += 15.0
        except ValueError:
            findings.append(f"Connection port is not a valid integer: '{port}'.")
            risk_score += 15.0
            
        # Rule 4: Connection Timeout check
        try:
            timeout_val = int(connect_timeout)
            if timeout_val <= 0 or timeout_val > 60:
                findings.append(f"Database connection timeout not set or set to unsafe boundary: {timeout_val} seconds.")
                risk_score += 15.0
                remediations.append("Restrict connection timeout to less than 15 seconds to prevent thread starvation under DoS.")
        except ValueError:
            findings.append(f"Connection timeout is not a valid integer: '{connect_timeout}'.")
            risk_score += 10.0
            
        # Rule 5: Row-Level Security metadata check
        enable_rls = context.get("enforce_rls", True)
        if not enable_rls:
            findings.append("Row-level security enforcement ('enforce_rls') is explicitly set to false.")
            risk_score += 25.0
            remediations.append("Ensure ALTER TABLE ENABLE ROW LEVEL SECURITY is executed on all customer-tenant data tables.")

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
            "checks_evaluated": 5
        }

    def get_default_secrets(self) -> Dict[str, Any]:
        return {
            "pg_default_port": 5432,
            "pg_ssl_mode": "verify-full",
            "pg_max_connections": 100
        }

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return [
            {"resource": "db.production.users", "effect": "deny"},
            {"resource": "db.staging.logs", "effect": "allow"}
        ]

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {
            "standards": ["OWASP Top 10 Database Checklist", "CIS PostgreSQL Benchmark", "DISA STIG PostgreSQL"],
            "frameworks": ["OWASP Top 10 Database Checklist", "CIS PostgreSQL Benchmark", "DISA STIG PostgreSQL"],
            "control_ids": ["PG-1.1", "PG-2.3", "PG-4.1", "DG-5.2"],
            "supported_drivers": ["psycopg2", "asyncpg", "pg8000", "sqlalchemy"]
        }

    def get_troubleshooting_tips(self) -> List[str]:
        return [
            "Enable row-level security (RLS) on tables storing PII or confidential data.",
            "Implement connection pooling (e.g. pgBouncer) instead of direct scaling.",
            "Generate short-lived database login credentials using IAM or HashiCorp Vault.",
            "Configure pg_hba.conf rules to enforce MD5/SCRAM-SHA-256 client auth methods.",
            "Regularly rotate database admin passwords and restrict root access to localhost."
        ]

    def get_scientific_constants(self) -> Dict[str, float]:
        return {
            "max_port_number": 65535.0,
            "default_idle_in_transaction_session_timeout_ms": 30000.0,
            "max_pg_temp_buffers_bytes": 8388608.0
        }


    def validate_query_timeouts(self, timeout_ms: int) -> bool:
        """Ensure query statement timeout is within safe boundary (1s to 5min)."""
        return 1000 <= timeout_ms <= 300000

    def validate_idle_transaction_timeouts(self, timeout_ms: int) -> bool:
        """Ensure idle transaction timeout is constrained."""
        return 1000 <= timeout_ms <= 60000

    def validate_max_connections_limit(self, max_conn: int) -> bool:
        """Ensure connection count does not exceed limits."""
        return 10 <= max_conn <= 5000

    def generate_pg_ssl_modes(self) -> List[str]:
        """Return standard PostgreSQL SSL connection parameters catalog."""
        return ["disable", "allow", "prefer", "require", "verify-ca", "verify-full"]

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        """Verify Host IPv4 address patterns."""
        if "host" in params:
            host = str(params["host"])
            ipv4_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
            if not re.match(ipv4_pattern, host) and host != "localhost":
                # Check for standard domain names
                if not re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", host):
                    return False
        return True
