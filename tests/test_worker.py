# Comprehensive Unit Tests for PolicyWorker simulations
import pytest
from sentinel_iac_engine.core.reconciler import PolicyReconciler
from sentinel_iac_engine.core.worker import PolicyWorker

def test_worker_initialization(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    worker = PolicyWorker(reconciler, poll_interval_sec=0.5)
    assert worker.reconciler == reconciler
    assert worker.poll_interval == 0.5
    assert len(worker.audit_log) == 0
    assert worker.get_latest_audit_status() == {}

def test_worker_poll_service_success(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    worker = PolicyWorker(reconciler)
    
    success = worker.poll_service_policy("leaf_service", {"DB_USER": "alice"})
    assert success is True
    
    status = worker.get_latest_audit_status()
    assert status["status"] == "SUCCESS"
    assert status["policy_id"] == "leaf_service"
    assert status["error"] is None
    assert "timestamp" in status
    
    assert len(worker.audit_log) == 1
    assert "leaf_service" in worker.reconciled_states
    
    # Verify the compiled state is correct
    state = worker.reconciled_states["leaf_service"]
    assert "secrets" in state
    assert "rules" in state

def test_worker_poll_service_failure(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    worker = PolicyWorker(reconciler)
    
    # Reconciling cycle_a throws CycleError
    success = worker.poll_service_policy("cycle_a")
    assert success is False
    
    status = worker.get_latest_audit_status()
    assert status["status"] == "FAILURE"
    assert "Cycle detected" in status["error"]
    assert len(worker.audit_log) == 1

def test_worker_multiple_polling_runs(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    worker = PolicyWorker(reconciler)
    
    # Run 1: success
    worker.poll_service_policy("leaf_service", {"DB_USER": "alice"})
    # Run 2: failure
    worker.poll_service_policy("cycle_a")
    # Run 3: success
    worker.poll_service_policy("middle_app", {"DB_USER": "bob"})
    
    assert len(worker.audit_log) == 3
    
    # Check execution sequence status
    assert worker.audit_log[0]["status"] == "SUCCESS"
    assert worker.audit_log[0]["policy_id"] == "leaf_service"
    
    assert worker.audit_log[1]["status"] == "FAILURE"
    assert worker.audit_log[1]["policy_id"] == "cycle_a"
    
    assert worker.audit_log[2]["status"] == "SUCCESS"
    assert worker.audit_log[2]["policy_id"] == "middle_app"

def test_worker_clear_logs(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    worker = PolicyWorker(reconciler)
    worker.poll_service_policy("leaf_service", {"DB_USER": "alice"})
    
    assert len(worker.audit_log) == 1
    worker.clear_audit_logs()
    assert len(worker.audit_log) == 0
    assert worker.get_latest_audit_status() == {}

def test_worker_extra_polling_many_services(mock_policies_dir):
    reconciler = PolicyReconciler(mock_policies_dir)
    worker = PolicyWorker(reconciler)
    
    # Poll 20 times in a loop
    for i in range(20):
        worker.poll_service_policy("leaf_service", {"DB_USER": f"user_{i}"})
        
    assert len(worker.audit_log) == 20
    assert worker.audit_log[0]["status"] == "SUCCESS"
    assert worker.audit_log[-1]["status"] == "SUCCESS"
