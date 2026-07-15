# C3 Method Resolution Order Linearizer with Custom Tie-Breaker
from typing import Callable, Dict, List, Set, Any
from sentinel_iac_engine.core.exceptions import CycleError, InconsistentMROError

def check_policy_cycles(load_policy_func: Callable[[str], dict], start_id: str) -> None:
    visited: Set[str] = set()
    stack: Set[str] = set()
    
    def dfs(pid: str) -> None:
        visited.add(pid)
        stack.add(pid)
        policy = load_policy_func(pid)
        for parent in policy.get("inherits", []):
            if parent in stack:
                raise CycleError(f"Cycle detected: {parent}")
            if parent not in visited:
                dfs(parent)
        stack.remove(pid)
        
    dfs(start_id)

def merge_lists(lists: List[List[str]]) -> List[str]:
    result: List[str] = []
    lists = [list(lst) for lst in lists if lst]
    while lists:
        candidates = []
        for lst in lists:
            head = lst[0]
            in_tail = False
            for other_lst in lists:
                if head in other_lst[1:]:
                    in_tail = True
                    break
            if not in_tail:
                if head not in candidates:
                    candidates.append(head)
        
        if not candidates:
            raise InconsistentMROError("Inconsistent hierarchy MRO")
        
        # Custom tie-breaker: resolve multiple candidates lexicographically
        if len(candidates) > 1:
            candidate = min(candidates)
        else:
            candidate = candidates[0]
            
        result.append(candidate)
        
        new_lists = []
        for lst in lists:
            if lst[0] == candidate:
                lst = lst[1:]
            if lst:
                new_lists.append(lst)
        lists = new_lists
    return result

def get_mro(load_policy_func: Callable[[str], dict], policy_id: str, memo: Dict[str, List[str]] = None) -> List[str]:
    if memo is None:
        memo = {}
        check_policy_cycles(load_policy_func, policy_id)
    if policy_id in memo:
        return memo[policy_id]
        
    policy = load_policy_func(policy_id)
    parents = policy.get("inherits", [])
    if not parents:
        res = [policy_id]
    else:
        parent_mros = [get_mro(load_policy_func, p, memo) for p in parents]
        res = [policy_id] + merge_lists(parent_mros + [parents])
        
    memo[policy_id] = res
    return res
