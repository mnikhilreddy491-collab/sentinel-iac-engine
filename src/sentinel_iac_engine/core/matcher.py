# Specificity-based segment wildcard matcher with parameter extraction
from typing import List, Dict, Any, Tuple

def split_pattern_by_dot(pattern: str) -> List[str]:
    parts = []
    curr = []
    brace_depth = 0
    for char in pattern:
        if char == '{':
            brace_depth += 1
            curr.append(char)
        elif char == '}':
            brace_depth -= 1
            curr.append(char)
        elif char == '.' and brace_depth == 0:
            parts.append(''.join(curr))
            curr = []
        else:
            curr.append(char)
    parts.append(''.join(curr))
    return parts

def get_segment_info(seg_str: str) -> Dict[str, Any]:
    if seg_str == '**':
        return {"type": "multi_wildcard"}
    if seg_str == '*':
        return {"type": "wildcard"}
    if seg_str.startswith('{') and seg_str.endswith('}'):
        return {"type": "extracted", "val": seg_str[1:-1]}
    if seg_str.startswith('!') and seg_str != '!*':
        return {"type": "negated", "val": seg_str[1:]}
    return {"type": "exact", "val": seg_str}

def match_segment(info: Dict[str, Any], res_seg: str) -> bool:
    seg_type = info["type"]
    if seg_type == 'exact':
        return res_seg == info["val"]
    if seg_type == 'negated':
        return res_seg != info["val"]
    if seg_type == 'wildcard':
        return True
    if seg_type == 'extracted':
        return True
    return False

def match_pattern(
    pat_infos: List[Dict[str, Any]], 
    resource_segments: List[str], 
    pat_idx: int, 
    res_idx: int, 
    extracted: Dict[str, str]
) -> Tuple[bool, Dict[str, str]]:
    if pat_idx == len(pat_infos) and res_idx == len(resource_segments):
        return True, extracted
        
    if pat_idx == len(pat_infos):
        return False, {}
        
    info = pat_infos[pat_idx]
    
    if info["type"] == 'multi_wildcard':
        for count in range(len(resource_segments) - res_idx + 1):
            success, new_extracted = match_pattern(
                pat_infos, resource_segments, pat_idx + 1, res_idx + count, dict(extracted)
            )
            if success:
                return True, new_extracted
        return False, {}
        
    if res_idx == len(resource_segments):
        return False, {}
        
    res_seg = resource_segments[res_idx]
    
    if match_segment(info, res_seg):
        new_extracted = dict(extracted)
        if info["type"] == 'extracted':
            new_extracted[info["val"]] = res_seg
        return match_pattern(pat_infos, resource_segments, pat_idx + 1, res_idx + 1, new_extracted)
        
    return False, {}

def compute_specificity(pat_infos: List[Dict[str, Any]]) -> int:
    score_map = {
        "exact": 10,
        "negated": 8,
        "extracted": 3,
        "wildcard": 1,
        "multi_wildcard": 1
    }
    return sum(score_map.get(info["type"], 0) for info in pat_infos)
