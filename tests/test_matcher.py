# Comprehensive Unit Tests for Policy resource segment matcher
import pytest
from sentinel_iac_engine.core.matcher import (
    split_pattern_by_dot, get_segment_info, match_pattern, compute_specificity
)

def test_split_pattern_by_dot():
    assert split_pattern_by_dot("a.b.c") == ["a", "b", "c"]
    assert split_pattern_by_dot("a.*.c") == ["a", "*", "c"]
    assert split_pattern_by_dot("a.**") == ["a", "**"]
    assert split_pattern_by_dot("a.b.{id}.*") == ["a", "b", "{id}", "*"]
    assert split_pattern_by_dot("") == [""]

def test_get_segment_info_types():
    assert get_segment_info("my_resource") == {"type": "exact", "val": "my_resource"}
    assert get_segment_info("*") == {"type": "wildcard"}
    assert get_segment_info("**") == {"type": "multi_wildcard"}
    assert get_segment_info("!admin") == {"type": "negated", "val": "admin"}
    assert get_segment_info("{service_id}") == {"type": "extracted", "val": "service_id"}
    assert get_segment_info("!*") == {"type": "exact", "val": "!*"}

def test_match_pattern_exact():
    pat = [get_segment_info(s) for s in ["app", "core", "read"]]
    res = ["app", "core", "read"]
    success, extracted = match_pattern(pat, res, 0, 0, {})
    assert success is True
    assert extracted == {}

def test_match_pattern_exact_mismatch():
    pat = [get_segment_info(s) for s in ["app", "core", "read"]]
    res = ["app", "core", "write"]
    success, _ = match_pattern(pat, res, 0, 0, {})
    assert success is False

def test_match_pattern_wildcard():
    pat = [get_segment_info(s) for s in ["app", "*", "read"]]
    s1, _ = match_pattern(pat, ["app", "core", "read"], 0, 0, {})
    s2, _ = match_pattern(pat, ["app", "billing", "read"], 0, 0, {})
    s3, _ = match_pattern(pat, ["app", "billing", "write"], 0, 0, {})
    
    assert s1 is True
    assert s2 is True
    assert s3 is False

def test_match_pattern_multi_wildcard():
    pat = [get_segment_info(s) for s in ["app", "**"]]
    s1, _ = match_pattern(pat, ["app", "core", "read"], 0, 0, {})
    s2, _ = match_pattern(pat, ["app", "billing", "invoice", "create"], 0, 0, {})
    s3, _ = match_pattern(pat, ["sys", "auth"], 0, 0, {})
    
    assert s1 is True
    assert s2 is True
    assert s3 is False

def test_match_pattern_negated():
    pat = [get_segment_info(s) for s in ["app", "!admin", "read"]]
    s1, _ = match_pattern(pat, ["app", "user", "read"], 0, 0, {})
    s2, _ = match_pattern(pat, ["app", "admin", "read"], 0, 0, {})
    
    assert s1 is True
    assert s2 is False

def test_match_pattern_extracted():
    pat = [get_segment_info(s) for s in ["app", "{user_id}", "profile"]]
    success, extracted = match_pattern(pat, ["app", "usr_9988", "profile"], 0, 0, {})
    assert success is True
    assert extracted == {"user_id": "usr_9988"}

def test_match_pattern_multiple_extracted():
    # pattern: tenant.{tenant_id}.service.{service_name}.*
    pat = [get_segment_info(s) for s in ["tenant", "{tenant_id}", "service", "{service_name}", "*"]]
    res = ["tenant", "t_1122", "service", "billing_engine", "read_logs"]
    success, extracted = match_pattern(pat, res, 0, 0, {})
    assert success is True
    assert extracted == {"tenant_id": "t_1122", "service_name": "billing_engine"}

def test_match_pattern_extracted_and_negated():
    # pattern: tenant.{tenant_id}.!public.*
    pat = [get_segment_info(s) for s in ["tenant", "{tenant_id}", "!public", "*"]]
    s1, e1 = match_pattern(pat, ["tenant", "t_11", "private", "write"], 0, 0, {})
    s2, _ = match_pattern(pat, ["tenant", "t_11", "public", "write"], 0, 0, {})
    
    assert s1 is True
    assert e1 == {"tenant_id": "t_11"}
    assert s2 is False

def test_compute_specificity_ranking():
    p1 = [get_segment_info(s) for s in ["app", "core", "read"]]
    p2 = [get_segment_info(s) for s in ["app", "{user_id}", "read"]]
    p3 = [get_segment_info(s) for s in ["app", "*", "read"]]
    p4 = [get_segment_info(s) for s in ["app", "**"]]
    p5 = [get_segment_info(s) for s in ["app", "!admin", "read"]]
    
    # Specificity rankings: exact > negated > extracted > wildcard > multi_wildcard
    assert compute_specificity(p1) == 30
    assert compute_specificity(p5) == 28
    assert compute_specificity(p2) == 23
    assert compute_specificity(p3) == 21
    assert compute_specificity(p4) == 11
    
    assert compute_specificity(p1) > compute_specificity(p5)
    assert compute_specificity(p5) > compute_specificity(p2)
    assert compute_specificity(p2) > compute_specificity(p3)
    assert compute_specificity(p3) > compute_specificity(p4)

def test_matcher_boundary_scenarios():
    # Pattern length > resource length
    pat1 = [get_segment_info(s) for s in ["a", "b", "c"]]
    res1 = ["a", "b"]
    s1, _ = match_pattern(pat1, res1, 0, 0, {})
    assert s1 is False
    
    # Resource length > pattern length (no multi wildcard)
    pat2 = [get_segment_info(s) for s in ["a", "b"]]
    res2 = ["a", "b", "c"]
    s2, _ = match_pattern(pat2, res2, 0, 0, {})
    assert s2 is False
    
    # Empty pattern vs empty resource
    assert match_pattern([], [], 0, 0, {}) == (True, {})
    
    # Empty pattern vs non-empty resource
    assert match_pattern([], ["a"], 0, 0, {}) == (False, {})

def test_double_wildcard_backtracking():
    # Pattern: a.**.b.c
    # Resource: a.x.y.b.c
    pat = [get_segment_info(s) for s in ["a", "**", "b", "c"]]
    success, _ = match_pattern(pat, ["a", "x", "y", "b", "c"], 0, 0, {})
    assert success is True
    
    # Resource: a.x.y.b.z (should fail)
    success2, _ = match_pattern(pat, ["a", "x", "y", "b", "z"], 0, 0, {})
    assert success2 is False

def test_complex_rule_specificity_comparison():
    # Sort order checking
    rules = [
        {"pattern": "app.core.*", "spec": compute_specificity([get_segment_info(s) for s in ["app", "core", "*"]])},
        {"pattern": "app.core.read", "spec": compute_specificity([get_segment_info(s) for s in ["app", "core", "read"]])},
        {"pattern": "app.**.read", "spec": compute_specificity([get_segment_info(s) for s in ["app", "**", "read"]])},
        {"pattern": "app.{user}.read", "spec": compute_specificity([get_segment_info(s) for s in ["app", "{user}", "read"]])}
    ]
    # Sort by descending specificity
    rules.sort(key=lambda x: -x["spec"])
    assert rules[0]["pattern"] == "app.core.read"
    assert rules[1]["pattern"] == "app.{user}/read" or rules[1]["pattern"] == "app.{user}.read"
    assert rules[2]["pattern"] == "app.core.*"
    assert rules[3]["pattern"] == "app.**.read"

def test_matcher_extra_long_segments_path():
    pat = [get_segment_info(s) for s in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "*"]]
    res = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p"]
    success, _ = match_pattern(pat, res, 0, 0, {})
    assert success is True

def test_matcher_extra_wildcards_at_multiple_positions():
    pat = [get_segment_info(s) for s in ["*", "b", "*", "d", "*"]]
    assert match_pattern(pat, ["a", "b", "c", "d", "e"], 0, 0, {})[0] is True
    assert match_pattern(pat, ["x", "b", "y", "d", "z"], 0, 0, {})[0] is True
    assert match_pattern(pat, ["a", "x", "c", "d", "e"], 0, 0, {})[0] is False

def test_matcher_extra_extraction_keys_special_chars():
    pat = [get_segment_info(s) for s in ["app", "{user-id_value}", "profile"]]
    success, extracted = match_pattern(pat, ["app", "usr-100", "profile"], 0, 0, {})
    assert success is True
    assert extracted == {"user-id_value": "usr-100"}

def test_matcher_extra_complex_double_wildcard_scenarios():
    # Pattern: a.**.c.**.e
    pat = [get_segment_info(s) for s in ["a", "**", "c", "**", "e"]]
    assert match_pattern(pat, ["a", "b", "c", "d", "e"], 0, 0, {})[0] is True
    assert match_pattern(pat, ["a", "b", "x", "c", "d", "y", "e"], 0, 0, {})[0] is True
    assert match_pattern(pat, ["a", "b", "c", "d"], 0, 0, {})[0] is False
