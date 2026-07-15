# Background worker runner simulation
import time
from typing import Dict, List, Any, Optional
from sentinel_iac_engine.core.reconciler import PolicyReconciler
from sentinel_iac_engine.core.exceptions import PolicyError

class PolicyWorker:
    def __init__(self, reconciler: PolicyReconciler, poll_interval_sec: float = 1.0) -> None:
        self.reconciler = reconciler
        self.poll_interval = poll_interval_sec
        self.audit_log: List[Dict[str, Any]] = []
        self.reconciled_states: Dict[str, Any] = {}

    def poll_service_policy(self, service_policy_id: str, env_vars: Optional[Dict[str, Any]] = None) -> bool:
        """Poll, compile, and record audit results."""
        timestamp = time.time()
        try:
            res = self.reconciler.reconcile(service_policy_id, env_vars)
            self.reconciled_states[service_policy_id] = res
            status = "SUCCESS"
            error_msg = None
        except PolicyError as err:
            status = "FAILURE"
            error_msg = str(err)
            
        log_entry = {
            "timestamp": timestamp,
            "policy_id": service_policy_id,
            "status": status,
            "error": error_msg
        }
        self.audit_log.append(log_entry)
        return status == "SUCCESS"

    def get_latest_audit_status(self) -> Dict[str, Any]:
        if not self.audit_log:
            return {}
        return self.audit_log[-1]

    def clear_audit_logs(self) -> None:
        self.audit_log.clear()
