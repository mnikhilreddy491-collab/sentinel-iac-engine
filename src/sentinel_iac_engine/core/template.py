# Template rendering engine with AST caching, loop parent scoping, and custom filters
import re
import os
import base64
import hashlib
import urllib.parse
from functools import lru_cache
from typing import Dict, Any, List, Optional, Tuple, Callable
from sentinel_iac_engine.core.exceptions import ResolutionError

class Scope:
    def __init__(self, parent: Optional['Scope'] = None, initial_dict: Optional[Dict[str, Any]] = None) -> None:
        self.parent = parent
        self.variables = initial_dict if initial_dict is not None else {}
        
    def get(self, name: str) -> Any:
        if name in self.variables:
            return self.variables[name]
        if self.parent:
            return self.parent.get(name)
        raise KeyError(name)
        
    def set(self, name: str, value: Any) -> None:
        self.variables[name] = value

class LoopStatus:
    def __init__(self, index: int, index0: int, first: bool, last: bool, length: int, parent: Optional['LoopStatus'] = None) -> None:
        self.index = index
        self.index0 = index0
        self.first = first
        self.last = last
        self.length = length
        self.parent = parent

@lru_cache(maxsize=1024)
def parse_template(template_str: str) -> List[Tuple[str, ...]]:
    pattern = re.compile(r'(\{\{.*?\}\}|\{%.*?%\})', re.DOTALL)
    parts = pattern.split(template_str)
    stack: List[Tuple[str, Optional[Any], List[Any]]] = [('root', None, [])]
    
    for part in parts:
        if not part:
            continue
        if part.startswith('{{') and part.endswith('}}'):
            stack[-1][2].append(('expression', part[2:-2].strip()))
        elif part.startswith('{%') and part.endswith('%}'):
            content = part[2:-2].strip()
            if content.startswith('if '):
                stack.append(('if', content[3:].strip(), []))
            elif content == 'else':
                if_type, if_cond, if_nodes = stack.pop()
                if if_type != 'if':
                    raise ResolutionError("Unexpected else")
                stack.append(('else', (if_cond, if_nodes), []))
            elif content == 'endif':
                top_type, top_info, top_nodes = stack.pop()
                if top_type == 'else':
                    if_cond, if_nodes = top_info
                    stack[-1][2].append(('if_else', if_cond, if_nodes, top_nodes))
                elif top_type == 'if':
                    stack[-1][2].append(('if_else', top_info, top_nodes, []))
            elif content.startswith('for '):
                for_match = re.match(r'^for\s+(\w+)\s+in\s+(.+)$', content)
                if not for_match:
                    raise ResolutionError(f"Malformed for block: {content}")
                item_var = for_match.group(1)
                rest = for_match.group(2).strip()
                if_parts = re.split(r'\s+if\s+', rest, maxsplit=1)
                iterable_expr = if_parts[0].strip()
                if_cond = if_parts[1].strip() if len(if_parts) > 1 else None
                stack.append(('for', (item_var, iterable_expr, if_cond), []))
            elif content == 'endfor':
                top_type, (item_var, iterable_expr, if_cond), for_nodes = stack.pop()
                stack[-1][2].append(('for', item_var, iterable_expr, if_cond, for_nodes))
            elif content.startswith('set '):
                set_match = re.match(r'^set\s+(\w+)\s*=\s*(.+)$', content)
                if not set_match:
                    raise ResolutionError(f"Malformed set directive: {content}")
                stack[-1][2].append(('set', set_match.group(1), set_match.group(2).strip()))
        else:
            stack[-1][2].append(('text', part))
            
    if len(stack) != 1 or stack[0][0] != 'root':
        raise ResolutionError("Unbalanced control blocks in template")
    return stack[0][2]

def split_by_pipe(expr_str: str) -> List[str]:
    parts = []
    curr = []
    in_quotes = False
    quote_char = None
    paren_depth = 0
    for char in expr_str:
        if in_quotes:
            if char == quote_char: 
                in_quotes = False
            curr.append(char)
        else:
            if char in ("'", '"'):
                in_quotes = True
                quote_char = char
                curr.append(char)
            elif char == '(':
                paren_depth += 1
                curr.append(char)
            elif char == ')':
                paren_depth -= 1
                curr.append(char)
            elif char == '|' and paren_depth == 0:
                parts.append(''.join(curr).strip())
                curr = []
            else:
                curr.append(char)
    parts.append(''.join(curr).strip())
    return parts

def parse_filter(filter_str: str) -> Tuple[str, List[str]]:
    filter_str = filter_str.strip()
    match = re.match(r'^(\w+)\((.*)\)$', filter_str)
    if match:
        name = match.group(1)
        args_str = match.group(2).strip()
        args = []
        if args_str:
            curr = []
            in_quotes = False
            for char in args_str:
                if in_quotes:
                    if char == quote_char: 
                        in_quotes = False
                    curr.append(char)
                else:
                    if char in ("'", '"'):
                        in_quotes = True
                        quote_char = char
                        curr.append(char)
                    elif char == ',':
                        args.append(''.join(curr).strip())
                        curr = []
                    else:
                        curr.append(char)
            args.append(''.join(curr).strip())
        return name, args
    return filter_str, []

def lookup_member(obj: Any, segment: str) -> Any:
    if isinstance(obj, dict):
        if segment in obj: 
            return obj[segment]
        raise ResolutionError(f"Key '{segment}' not found")
    if isinstance(obj, (list, tuple)) and segment.isdigit():
        return obj[int(segment)]
    try:
        return getattr(obj, segment)
    except AttributeError:
        raise ResolutionError(f"Attr '{segment}' not found")

def resolve_path(path_str: str, scope: Scope, secret_resolver: Callable[[str], Any], env_vars: Optional[Dict[str, Any]]) -> Any:
    segments = path_str.split('.')
    first = segments[0]
    if first in ('secret', 'secrets'):
        val = secret_resolver(segments[1])
        curr = val
        remaining = segments[2:]
    elif first in ('env', 'envs'):
        env_name = segments[1]
        if env_vars is not None and env_name in env_vars: 
            val = env_vars[env_name]
        elif env_name in os.environ: 
            val = os.environ[env_name]
        else: 
            raise ResolutionError(f"Missing env variable: {env_name}")
        curr = val
        remaining = segments[2:]
    else:
        try:
            curr = scope.get(first)
            remaining = segments[1:]
        except KeyError:
            if len(segments) < 2:
                raise ResolutionError(f"Invalid expression format: {path_str}")
            try: 
                curr = secret_resolver(first)
            except Exception: 
                raise ResolutionError(f"Var '{first}' unresolved")
            remaining = segments[1:]
    for seg in remaining:
        curr = lookup_member(curr, seg)
    return curr

def evaluate_operand(expr_str: str, scope: Scope, secret_resolver: Callable[[str], Any], env_vars: Optional[Dict[str, Any]]) -> Any:
    expr_str = expr_str.strip()
    if expr_str == 'true': 
        return True
    if expr_str == 'false': 
        return False
    if expr_str.startswith("'") and expr_str.endswith("'"): 
        return expr_str[1:-1]
    if expr_str.startswith('"') and expr_str.endswith('"'): 
        return expr_str[1:-1]
    if expr_str.isdigit() or (expr_str.startswith('-') and expr_str[1:].isdigit()): 
        return int(expr_str)
    return resolve_path(expr_str, scope, secret_resolver, env_vars)

def evaluate_expression(expr_str: str, scope: Scope, secret_resolver: Callable[[str], Any], env_vars: Optional[Dict[str, Any]]) -> Any:
    parts = split_by_pipe(expr_str)
    base_expr = parts[0]
    filter_parts = parts[1:]
    first_is_default = False
    default_arg = None
    if filter_parts:
        fname, fargs = parse_filter(filter_parts[0])
        if fname == 'default':
            first_is_default = True
            default_arg = fargs[0]
            
    try:
        val = evaluate_operand(base_expr, scope, secret_resolver, env_vars)
        is_missing = False
    except ResolutionError:
        if first_is_default:
            val = None
            is_missing = True
        else: 
            raise
            
    filters_to_process = filter_parts
    if first_is_default:
        if is_missing or val is None or val == "" or val == []:
            val = evaluate_operand(default_arg, scope, secret_resolver, env_vars)
        filters_to_process = filter_parts[1:]
        
    for fstr in filters_to_process:
        fname, fargs = parse_filter(fstr)
        if fname == 'default':
            if val is None or val == "" or val == []:
                val = evaluate_operand(fargs[0], scope, secret_resolver, env_vars)
        elif fname == 'upper': 
            val = str(val).upper()
        elif fname == 'lower': 
            val = str(val).lower()
        elif fname == 'base64': 
            val = base64.b64encode(str(val).encode('utf-8')).decode('utf-8')
        elif fname == 'sha256': 
            val = hashlib.sha256(str(val).encode('utf-8')).hexdigest()
        elif fname == 'length': 
            val = len(val)
        elif fname == 'join':
            sep = evaluate_operand(fargs[0], scope, secret_resolver, env_vars)
            val = sep.join(str(i) for i in val)
        elif fname == 'slice':
            start = int(evaluate_operand(fargs[0], scope, secret_resolver, env_vars))
            end = int(evaluate_operand(fargs[1], scope, secret_resolver, env_vars))
            val = val[start:end]
        elif fname == 'urlencode':
            val = urllib.parse.quote(str(val))
        elif fname == 'truncate':
            length = int(evaluate_operand(fargs[0], scope, secret_resolver, env_vars))
            s = str(val)
            val = s[:length] + "..." if len(s) > length else s
    return val

def evaluate_condition(cond_str: str, scope: Scope, secret_resolver: Callable[[str], Any], env_vars: Optional[Dict[str, Any]]) -> bool:
    op = '==' if '==' in cond_str else '!='
    parts = cond_str.split(op, 1)
    left_val = evaluate_operand(parts[0], scope, secret_resolver, env_vars)
    right_val = evaluate_operand(parts[1], scope, secret_resolver, env_vars)
    
    def try_int(v: Any) -> Optional[int]:
        try: 
            return int(str(v).strip())
        except ValueError: 
            return None
        
    l_int, r_int = try_int(left_val), try_int(right_val)
    if l_int is not None and r_int is not None:
        left_val, right_val = l_int, r_int
    return left_val == right_val if op == '==' else left_val != right_val

def render_nodes(nodes: List[Tuple[str, ...]], scope: Scope, secret_resolver: Callable[[str], Any], env_vars: Optional[Dict[str, Any]]) -> str:
    parts = []
    for node in nodes:
        ntype = node[0]
        if ntype == 'text': 
            parts.append(node[1])
        elif ntype == 'expression':
            val = evaluate_expression(node[1], scope, secret_resolver, env_vars)
            parts.append(str(val) if val is not None else "")
        elif ntype == 'set': 
            scope.set(node[1], evaluate_expression(node[2], scope, secret_resolver, env_vars))
        elif ntype == 'if_else':
            cond, t_nodes, f_nodes = node[1], node[2], node[3]
            nodes_to_render = t_nodes if evaluate_condition(cond, scope, secret_resolver, env_vars) else f_nodes
            parts.append(render_nodes(nodes_to_render, scope, secret_resolver, env_vars))
        elif ntype == 'for':
            item_var, iter_expr, if_cond, loop_nodes = node[1], node[2], node[3], node[4]
            iterable = evaluate_expression(iter_expr, scope, secret_resolver, env_vars)
            
            filtered = []
            for item in iterable:
                item_scope = Scope(parent=scope, initial_dict={item_var: item})
                if if_cond is None or evaluate_condition(if_cond, item_scope, secret_resolver, env_vars):
                    filtered.append(item)
                    
            length = len(filtered)
            parent_loop_status = None
            try:
                parent_loop_status = scope.get('loop')
            except KeyError:
                pass
                
            for idx, item in enumerate(filtered):
                loop_status = LoopStatus(idx + 1, idx, idx == 0, idx == length - 1, length, parent=parent_loop_status)
                loop_scope = Scope(parent=scope, initial_dict={item_var: item, 'loop': loop_status})
                parts.append(render_nodes(loop_nodes, loop_scope, secret_resolver, env_vars))
    return ''.join(parts)
