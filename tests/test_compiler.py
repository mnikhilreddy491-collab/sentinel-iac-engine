# Comprehensive Unit Tests for Policy compiler
import pytest
from sentinel_iac_engine.core.exceptions import PolicyError
from sentinel_iac_engine.core.compiler import PolicyCompiler

def test_validate_syntax_valid():
    compiler = PolicyCompiler()
    policy = {
        "inherits": ["base_sec"],
        "rules": [{"resource": "app.core", "effect": "allow"}]
    }
    assert compiler.validate_syntax(policy) is True
    
    # Empty inherits is valid
    policy_no_inherits = {
        "rules": [{"resource": "app.core", "effect": "allow"}]
    }
    assert compiler.validate_syntax(policy_no_inherits) is True

def test_validate_syntax_invalid_root():
    compiler = PolicyCompiler()
    with pytest.raises(PolicyError) as exc_info:
        compiler.validate_syntax([])
    assert "Policy root must be a JSON dictionary" in str(exc_info.value)
    
    with pytest.raises(PolicyError):
        compiler.validate_syntax("not_even_a_list")

def test_validate_syntax_invalid_inherits():
    compiler = PolicyCompiler()
    with pytest.raises(PolicyError):
        compiler.validate_syntax({"inherits": "string_instead_of_list"})
        
    with pytest.raises(PolicyError):
        compiler.validate_syntax({"inherits": 1234})

def test_validate_syntax_invalid_inherits_type():
    compiler = PolicyCompiler()
    with pytest.raises(PolicyError) as exc_info:
        compiler.validate_syntax({"inherits": [123, "valid_name"]})
    assert "Inherits name must be string" in str(exc_info.value)
    
    with pytest.raises(PolicyError):
        compiler.validate_syntax({"inherits": [None]})

def test_validate_semantic_rules_valid():
    compiler = PolicyCompiler()
    policy = {
        "rules": [
            {"resource": "app.core.read", "effect": "allow"},
            {"resource": "sys.auth.sudo", "effect": "deny"},
            {"resource": "app.billing.*", "effect": "allow"}
        ]
    }
    errors = compiler.validate_semantic_rules(policy)
    assert len(errors) == 0

def test_validate_semantic_rules_invalid_types():
    compiler = PolicyCompiler()
    policy = {
        "rules": "not_a_list"
    }
    errors = compiler.validate_semantic_rules(policy)
    assert "Rules element must be a list" in errors[0]
    
    policy_ints = {
        "rules": [1, 2, 3]
    }
    errors_ints = compiler.validate_semantic_rules(policy_ints)
    assert len(errors_ints) == 3
    assert "must be a dictionary" in errors_ints[0]

def test_validate_semantic_rules_invalid_elements():
    compiler = PolicyCompiler()
    policy = {
        "rules": [
            {"resource": "app.core", "effect": "invalid_effect"}, # wrong effect
            {"effect": "allow"}, # missing resource
            {"resource": "app core", "effect": "allow"}, # resource space
            {"resource": "", "effect": "allow"}, # empty resource
            {"resource": 1234, "effect": "allow"}, # non-string resource
            "not_a_dict"
        ]
    }
    errors = compiler.validate_semantic_rules(policy)
    assert len(errors) == 6
    assert "must be 'allow' or 'deny'" in errors[0]
    assert "missing required 'resource'" in errors[1]
    assert "cannot contain whitespace" in errors[2]
    assert "must be a non-empty string" in errors[3]
    assert "must be a non-empty string" in errors[4]
    assert "must be a dictionary" in errors[5]

def test_compile_schema_context_success():
    compiler = PolicyCompiler()
    policy = {
        "inherits": ["base"],
        "secrets": {"api_key": "abc", "other": "def"},
        "rules": [{"resource": "app.core", "effect": "allow"}]
    }
    ctx = compiler.compile_schema_context("my_policy", policy)
    assert ctx["policy_id"] == "my_policy"
    assert ctx["inherits"] == ["base"]
    assert ctx["secrets_count"] == 2
    assert ctx["rules_count"] == 1

def test_compile_schema_context_semantic_error():
    compiler = PolicyCompiler()
    policy = {
        "rules": [{"resource": "app.core"}] # missing effect
    }
    with pytest.raises(PolicyError) as exc_info:
        compiler.compile_schema_context("my_policy", policy)
    assert "Semantic compilation errors" in str(exc_info.value)
    
    policy_no_rules_key = {
        "inherits": []
    }
    # No rules key is semantically valid (0 rules)
    ctx = compiler.compile_schema_context("empty_rules", policy_no_rules_key)
    assert ctx["rules_count"] == 0

def test_compiler_extra_validate_empty_dict():
    compiler = PolicyCompiler()
    # Empty inherits and rules keys is valid schema-wise
    assert compiler.validate_syntax({}) is True
    assert compiler.validate_semantic_rules({}) == []

def test_compiler_extra_key_typing_validations():
    compiler = PolicyCompiler()
    # Semantic rules checks for integer keys or missing values
    policy = {
        "rules": [
            {"resource": "app.core", "effect": "allow"},
            123, # Wrong type
            {"resource": "app.billing", "effect": "deny"}
        ]
    }
    errors = compiler.validate_semantic_rules(policy)
    assert len(errors) == 1
    assert "must be a dictionary" in errors[0]
