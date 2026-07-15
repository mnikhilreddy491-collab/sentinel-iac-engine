# Policy Schema JSON Syntax Compiler and Semantic Validator
from typing import Dict, Any, List
from sentinel_iac_engine.core.exceptions import PolicyError

class PolicyCompiler:
    def __init__(self) -> None:
        pass

    def validate_syntax(self, policy_data: Dict[str, Any]) -> bool:
        """Verify basic schema structural constraints."""
        if not isinstance(policy_data, dict):
            raise PolicyError("Policy root must be a JSON dictionary object")
        
        if "inherits" in policy_data:
            if not isinstance(policy_data["inherits"], list):
                raise PolicyError("Inherits list must be a list of strings")
            for parent in policy_data["inherits"]:
                if not isinstance(parent, str):
                    raise PolicyError(f"Inherits name must be string: {parent}")
                    
        if "rules" in policy_data:
            if not isinstance(policy_data["rules"], list):
                raise PolicyError("Rules element must be a list of objects")
                
        if "secrets" in policy_data:
            if not isinstance(policy_data["secrets"], dict):
                raise PolicyError("Secrets element must be a dictionary object")
                
        return True

    def validate_semantic_rules(self, policy_data: Dict[str, Any]) -> List[str]:
        """Check rules semantic violations (e.g. invalid effects, resources, or fields)."""
        errors: List[str] = []
        rules = policy_data.get("rules", [])
        if not isinstance(rules, list):
            errors.append("Rules element must be a list of objects")
            return errors

        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(f"Rule at index {idx} must be a dictionary")
                continue
            if "resource" not in rule:
                errors.append(f"Rule at index {idx} is missing required 'resource' field")
            else:
                res = rule["resource"]
                if not isinstance(res, str) or not res.strip():
                    errors.append(f"Rule at index {idx} 'resource' field must be a non-empty string")
                elif " " in res:
                    errors.append(f"Rule at index {idx} 'resource' '{res}' cannot contain whitespace")
            
            if "effect" not in rule:
                errors.append(f"Rule at index {idx} is missing required 'effect' field")
            else:
                eff = rule["effect"]
                if eff not in ("allow", "deny"):
                    errors.append(f"Rule at index {idx} 'effect' must be 'allow' or 'deny', got '{eff}'")
        return errors

    def compile_schema_context(self, policy_id: str, policy_data: Dict[str, Any]) -> Dict[str, Any]:
        """Compile syntax and parse default scopes."""
        self.validate_syntax(policy_data)
        semantic_errors = self.validate_semantic_rules(policy_data)
        if semantic_errors:
            raise PolicyError(f"Semantic compilation errors: {'; '.join(semantic_errors)}")
        return {
            "policy_id": policy_id,
            "inherits": policy_data.get("inherits", []),
            "secrets_count": len(policy_data.get("secrets", {})),
            "rules_count": len(policy_data.get("rules", []))
        }
