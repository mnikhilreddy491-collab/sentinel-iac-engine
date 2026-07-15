# Main PolicyReconciler Core Engine
import os
import json
from typing import Dict, Any, List, Tuple, Optional
from sentinel_iac_engine.core.exceptions import (
    CycleError, SecretCycleError, DepthError, ResolutionError
)
from sentinel_iac_engine.core.linearizer import check_policy_cycles, get_mro
from sentinel_iac_engine.core.matcher import (
    split_pattern_by_dot, get_segment_info, match_pattern, compute_specificity
)
from sentinel_iac_engine.core.template import Scope, render_nodes, parse_template

class PolicyReconciler:
    def __init__(self, policies_dir: str) -> None:
        self.policies_dir = policies_dir
        self._policy_cache: Dict[str, dict] = {}

    def _load_policy(self, policy_id: str) -> dict:
        if policy_id in self._policy_cache:
            return self._policy_cache[policy_id]
        path = os.path.join(self.policies_dir, f"{policy_id}.json")
        if not os.path.exists(path):
            raise ResolutionError(f"Policy file {path} not found")
        with open(path, 'r', encoding='utf-8') as f:
            policy = json.load(f)
        self._policy_cache[policy_id] = policy
        return policy

    def _get_rules_with_metadata(self, service_policy_id: str) -> List[Dict[str, Any]]:
        mro = get_mro(self._load_policy, service_policy_id)
        rules_with_metadata = []
        for policy_precedence_index, policy_id in enumerate(mro):
            policy = self._load_policy(policy_id)
            for rule_index_within_policy, rule in enumerate(policy.get("rules", [])):
                rules_with_metadata.append({
                    "rule": rule,
                    "policy_precedence_index": policy_precedence_index,
                    "rule_index_within_policy": rule_index_within_policy
                })
        return rules_with_metadata

    def reconcile(self, service_policy_id: str, env_vars: Optional[dict] = None) -> Dict[str, Any]:
        check_policy_cycles(self._load_policy, service_policy_id)
        mro = get_mro(self._load_policy, service_policy_id)
        raw_secrets = {}
        for policy_id in reversed(mro):
            raw_secrets.update(self._load_policy(policy_id).get("secrets", {}))
            
        rendered_secrets = {}
        rendering_stack = []
        
        def resolve_secret(key: str) -> Any:
            if key in rendered_secrets: 
                return rendered_secrets[key]
            if key in rendering_stack:
                raise SecretCycleError(f"Secret cycle: {key}")
            if len(rendering_stack) >= 5:
                raise DepthError("Interpolation depth exceeded")
            if key not in raw_secrets:
                raise ResolutionError(f"Secret '{key}' missing")
            val = raw_secrets[key]
            if isinstance(val, str):
                rendering_stack.append(key)
                try:
                    rendered = render_nodes(parse_template(val), Scope(), resolve_secret, env_vars)
                finally:
                    rendering_stack.pop()
                rendered_secrets[key] = rendered
                return rendered
            rendered_secrets[key] = val
            return val

        for key in raw_secrets:
            resolve_secret(key)
        all_rules = []
        for policy_id in reversed(mro):
            all_rules.extend(self._load_policy(policy_id).get("rules", []))
        return {"secrets": rendered_secrets, "rules": all_rules}

    def is_allowed(self, service_policy_id: str, resource: str, env_vars: Optional[dict] = None) -> bool:
        allowed, _ = self.check_access(service_policy_id, resource, env_vars)
        return allowed

    def get_mro(self, service_policy_id: str) -> List[str]:
        return get_mro(self._load_policy, service_policy_id)

    def check_access(self, service_policy_id: str, resource: str, env_vars: Optional[dict] = None) -> Tuple[bool, Dict[str, str]]:
        check_policy_cycles(self._load_policy, service_policy_id)
        rules_with_metadata = self._get_rules_with_metadata(service_policy_id)
        resource_segments = resource.split('.')
        matched_rules = []
        
        for r_meta in rules_with_metadata:
            pattern = r_meta["rule"]["resource"]
            pat_infos = [get_segment_info(seg) for seg in split_pattern_by_dot(pattern)]
            success, extracted = match_pattern(pat_infos, resource_segments, 0, 0, {})
            if success:
                matched_rules.append({
                    "rule": r_meta["rule"],
                    "specificity": compute_specificity(pat_infos),
                    "policy_precedence_index": r_meta["policy_precedence_index"],
                    "rule_index_within_policy": r_meta["rule_index_within_policy"],
                    "extracted": extracted
                })
        if not matched_rules:
            return False, {}
        matched_rules.sort(key=lambda x: (
            -x["specificity"],
            x["policy_precedence_index"],
            0 if x["rule"]["effect"] == "deny" else 1,
            x["rule_index_within_policy"]
        ))
        best = matched_rules[0]
        return best["rule"]["effect"] == "allow", best["extracted"]
