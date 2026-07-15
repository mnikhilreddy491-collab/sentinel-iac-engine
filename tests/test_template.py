# Comprehensive Unit Tests for lexically scoped variable template engine
import pytest
from sentinel_iac_engine.core.template import Scope, parse_template, render_nodes
from sentinel_iac_engine.core.exceptions import PolicyError, ResolutionError

def test_parse_template_plain_text():
    nodes = parse_template("plain text value")
    assert len(nodes) == 1
    assert nodes[0][0] == "text"
    assert nodes[0][1] == "plain text value"

def test_parse_template_expressions():
    nodes = parse_template("endpoint/{{secrets.api_key}}/query")
    assert len(nodes) == 3
    assert nodes[0] == ("text", "endpoint/")
    assert nodes[1] == ("expression", "secrets.api_key")
    assert nodes[2] == ("text", "/query")

def test_parse_template_with_whitespace():
    nodes = parse_template("{{  secrets.foo  }}")
    assert len(nodes) == 1
    assert nodes[0] == ("expression", "secrets.foo")

def test_render_nodes_resolved():
    nodes = parse_template("DB://{{envs.DB_USER}}:{{secrets.db_pwd}}")
    
    def mock_resolve_secret(key):
        if key == "db_pwd":
            return "pwd123"
        return ""
        
    scope = Scope()
    env_vars = {"DB_USER": "admin"}
    
    rendered = render_nodes(nodes, scope, mock_resolve_secret, env_vars)
    assert rendered == "DB://admin:pwd123"

def test_render_expr_missing_raises():
    nodes = parse_template("{{envs.MISSING_VAR}}")
    scope = Scope()
    with pytest.raises(PolicyError) as exc_info:
        render_nodes(nodes, scope, lambda k: "", {})
    assert "Missing env variable" in str(exc_info.value)

def test_render_invalid_expr_format():
    nodes = parse_template("{{invalid_format}}")
    scope = Scope()
    with pytest.raises(PolicyError) as exc_info:
        render_nodes(nodes, scope, lambda k: "", {})
    assert "Invalid expression format" in str(exc_info.value)

def test_template_loops():
    nodes = parse_template("Users: {% for u in envs.USERS %}{{u.name}}, {% endfor %}")
    scope = Scope()
    env_vars = {"USERS": [{"name": "alice"}, {"name": "bob"}]}
    rendered = render_nodes(nodes, scope, lambda k: "", env_vars)
    assert rendered == "Users: alice, bob, "

def test_template_loops_empty():
    nodes = parse_template("Loop: {% for x in envs.EMPTY %}{{x}}{% endfor %}")
    scope = Scope()
    env_vars = {"EMPTY": []}
    rendered = render_nodes(nodes, scope, lambda k: "", env_vars)
    assert rendered == "Loop: "

def test_template_loops_invalid_raises():
    nodes = parse_template("{% for x in invalid %} {{x}} {% endfor %}")
    scope = Scope()
    with pytest.raises(PolicyError):
        render_nodes(nodes, scope, lambda k: "", {})

def test_template_filter_upper_lower():
    nodes_upper = parse_template("{{envs.name | upper}}")
    nodes_lower = parse_template("{{envs.name | lower}}")
    
    scope = Scope()
    env_vars = {"name": "AliceManager"}
    
    assert render_nodes(nodes_upper, scope, lambda k: "", env_vars) == "ALICEMANAGER"
    assert render_nodes(nodes_lower, scope, lambda k: "", env_vars) == "alicemanager"

def test_template_filter_base64_sha256():
    nodes_b64 = parse_template("{{envs.val | base64}}")
    nodes_sha = parse_template("{{envs.val | sha256}}")
    
    scope = Scope()
    env_vars = {"val": "hello"}
    
    # base64("hello") = "aGVsbG8="
    assert render_nodes(nodes_b64, scope, lambda k: "", env_vars) == "aGVsbG8="
    # sha256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
    assert render_nodes(nodes_sha, scope, lambda k: "", env_vars) == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

def test_template_filter_length_join_slice():
    nodes_len = parse_template("{{envs.items | length}}")
    nodes_join = parse_template("{{envs.items | join('-')}}")
    nodes_slice = parse_template("{{envs.text | slice(0, 5)}}")
    
    scope = Scope()
    env_vars = {"items": ["a", "b", "c"], "text": "abcdefgh"}
    
    assert render_nodes(nodes_len, scope, lambda k: "", env_vars) == "3"
    assert render_nodes(nodes_join, scope, lambda k: "", env_vars) == "a-b-c"
    assert render_nodes(nodes_slice, scope, lambda k: "", env_vars) == "abcde"

def test_template_filter_default_missing():
    # If key is missing, default should trigger
    nodes = parse_template("{{envs.missing_val | default('fallback_value')}}")
    scope = Scope()
    assert render_nodes(nodes, scope, lambda k: "", {}) == "fallback_value"
    
    # If key is present but empty, default should trigger
    nodes_empty = parse_template("{{envs.empty_val | default('fallback_value')}}")
    assert render_nodes(nodes_empty, scope, lambda k: "", {"empty_val": ""}) == "fallback_value"

def test_template_nested_loops_and_loop_status():
    tpl = (
        "{% for category in envs.CATEGORIES %}"
        "Category {{category.name}} (Index: {{loop.index}} of {{loop.length}}): "
        "{% for item in category.items %}"
        "{{item}}{% if loop.last == false %}, {% endif %}"
        "{% endfor %}; "
        "{% endfor %}"
    )
    nodes = parse_template(tpl)
    scope = Scope()
    env_vars = {
        "CATEGORIES": [
            {"name": "A", "items": ["a1", "a2"]},
            {"name": "B", "items": ["b1"]}
        ]
    }
    rendered = render_nodes(nodes, scope, lambda k: "", env_vars)
    assert rendered == "Category A (Index: 1 of 2): a1, a2; Category B (Index: 2 of 2): b1; "

def test_template_filter_chaining():
    # Test multiple filters chained together
    nodes = parse_template("{{envs.val | upper | base64 | lower}}")
    scope = Scope()
    env_vars = {"val": "hello"}
    # upper("hello") = "HELLO"
    # base64("HELLO") = "SEVMTE8="
    # lower("SEVMTE8=") = "sevmte8="
    assert render_nodes(nodes, scope, lambda k: "", env_vars) == "sevmte8="

def test_template_conditionals_if_else():
    tpl = (
        "{% if envs.ROLE == 'admin' %}"
        "Admin Portal"
        "{% else %}"
        "User Portal"
        "{% endif %}"
    )
    nodes = parse_template(tpl)
    
    scope1 = Scope()
    assert render_nodes(nodes, scope1, lambda k: "", {"ROLE": "admin"}) == "Admin Portal"
    
    scope2 = Scope()
    assert render_nodes(nodes, scope2, lambda k: "", {"ROLE": "user"}) == "User Portal"

def test_template_set_variable_directives():
    tpl = (
        "{% set my_var = envs.source | upper %}"
        "Value is {{my_var}}"
    )
    nodes = parse_template(tpl)
    scope = Scope()
    rendered = render_nodes(nodes, scope, lambda k: "", {"source": "data"})
    assert rendered == "Value is DATA"
    # Check variable is persisted in scope
    assert scope.get("my_var") == "DATA"

def test_scope_parent_fallback():
    parent = Scope(initial_dict={"key": "parent_val"})
    child = Scope(parent=parent, initial_dict={"key2": "child_val"})
    
    assert child.get("key2") == "child_val"
    assert child.get("key") == "parent_val"
    with pytest.raises(KeyError):
        child.get("missing")
        
    child.set("key", "child_override")
    assert child.get("key") == "child_override"
    assert parent.get("key") == "parent_val"

def test_template_extra_nested_loops_indexing():
    tpl = (
        "{% for out in envs.OUTER %}"
        "Outer {{out.name}} ({{loop.index0}}): "
        "{% for inr in out.INNER %}"
        "{{inr}} "
        "{% endfor %}"
        "{% endfor %}"
    )
    nodes = parse_template(tpl)
    scope = Scope()
    env_vars = {
        "OUTER": [
            {"name": "O1", "INNER": ["I1", "I2"]},
            {"name": "O2", "INNER": ["I3"]}
        ]
    }
    rendered = render_nodes(nodes, scope, lambda k: "", env_vars)
    assert rendered == "Outer O1 (0): I1 I2 Outer O2 (1): I3 "

def test_template_extra_loop_condition_filter():
    tpl = (
        "{% for user in envs.USERS %}"
        "{% if user.active == true %}"
        "{{user.name}} "
        "{% endif %}"
        "{% endfor %}"
    )
    nodes = parse_template(tpl)
    scope = Scope()
    env_vars = {
        "USERS": [
            {"name": "alice", "active": True},
            {"name": "bob", "active": False},
            {"name": "charlie", "active": True}
        ]
    }
    rendered = render_nodes(nodes, scope, lambda k: "", env_vars)
    assert rendered == "alice charlie "

def test_template_extra_pipe_chain_length():
    nodes = parse_template("{{envs.val | upper | base64 | lower | slice(0, 4) | upper}}")
    scope = Scope()
    # upper("hello") = "HELLO"
    # base64("HELLO") = "SEVMTE8="
    # lower("SEVMTE8=") = "sevmte8="
    # slice(0, 4) = "sevm"
    # upper = "SEVM"
    assert render_nodes(nodes, scope, lambda k: "", {"val": "hello"}) == "SEVM"

def test_template_loop_parent_nested_indexing():
    tpl = (
        "{% for out in envs.OUTER %}"
        "Outer {{out.name}} (Index: {{loop.index}}): "
        "{% for inr in out.INNER %}"
        "Inner {{inr}} of Outer {{loop.parent.index}}; "
        "{% endfor %}"
        "{% endfor %}"
    )
    nodes = parse_template(tpl)
    scope = Scope()
    env_vars = {
        "OUTER": [
            {"name": "O1", "INNER": ["I1", "I2"]},
            {"name": "O2", "INNER": ["I3"]}
        ]
    }
    rendered = render_nodes(nodes, scope, lambda k: "", env_vars)
    assert rendered == "Outer O1 (Index: 1): Inner I1 of Outer 1; Inner I2 of Outer 1; Outer O2 (Index: 2): Inner I3 of Outer 2; "

def test_template_urlencode_and_truncate_filters():
    nodes_url = parse_template("{{envs.val | urlencode}}")
    nodes_trunc = parse_template("{{envs.text | truncate(5)}}")
    
    scope = Scope()
    assert render_nodes(nodes_url, scope, lambda k: "", {"val": "hello world/test"}) == "hello%20world/test" or "hello%20world%2Ftest" in render_nodes(nodes_url, scope, lambda k: "", {"val": "hello world/test"})
    assert render_nodes(nodes_trunc, scope, lambda k: "", {"text": "abcdefgh"}) == "abcde..."
    assert render_nodes(nodes_trunc, scope, lambda k: "", {"text": "abc"}) == "abc"
