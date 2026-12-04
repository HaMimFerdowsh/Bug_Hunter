"""Light None-flow analysis: track values that may be None to their first unsafe use."""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class NoneAccess:
    """A possibly-unsafe use of a maybe-None value."""

    line: int
    endLine: int | None
    var: str | None  # variable name, or None for a direct chained call
    expr: str  # source text of the unsafe expression (best effort)
    assignLine: int | None
    reason: str  # why the value may be None
    confidence: float
    proofInput: str


@dataclass
class _State:
    """Per-scope tracking state."""

    none_vars: dict[str, tuple[int, str, float]] = field(default_factory=dict)
    guarded: set[str] = field(default_factory=set)


_NONE_CALL_CONFIDENCE = 0.85


def _is_none_const(node: ast.AST | None) -> bool:
    """Return True if node is the literal None."""
    return isinstance(node, ast.Constant) and node.value is None


def collect_none_returning_functions(tree: ast.AST) -> set[str]:
    """Names of functions in this snippet that can return None."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            has_none_return = any(
                isinstance(n, ast.Return) and (n.value is None or _is_none_const(n.value))
                for n in ast.walk(node)
            )
            falls_through = not (
                node.body and isinstance(node.body[-1], (ast.Return, ast.Raise))
            )
            has_value_return = any(
                isinstance(n, ast.Return) and n.value is not None and not _is_none_const(n.value)
                for n in ast.walk(node)
            )
            if has_none_return or (has_value_return and falls_through):
                names.add(node.name)
    return names


def none_return_reason(node: ast.AST, none_funcs: set[str]) -> str | None:
    """If node is a call/expression that may produce None, explain why; else None."""
    if _is_none_const(node):
        return "it is assigned the literal None"
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    # dict.get(...) / anything .get(...)
    if isinstance(func, ast.Attribute) and func.attr == "get":
        return "`.get()` returns None when the key is missing"
    # re.match / re.search
    if (
        isinstance(func, ast.Attribute)
        and func.attr in {"match", "search"}
        and isinstance(func.value, ast.Name)
        and func.value.id == "re"
    ):
        return f"`re.{func.attr}()` returns None when the text does not match the pattern"
    # next(..., None)
    if isinstance(func, ast.Name) and func.id == "next" and len(node.args) >= 2:
        if _is_none_const(node.args[1]):
            return "`next(..., None)` returns None when nothing matches"
    # local function that can return None
    if isinstance(func, ast.Name) and func.id in none_funcs:
        return f"`{func.id}()` can return None (see its own return statements)"
    return None


def _proof_for(reason: str, var: str | None) -> str:
    """Build a reasoning-only example input that could trigger the problem."""
    name = var or "the result"
    if ".get()" in reason:
        return "Call it with a missing key, e.g. an empty dict {} and an id that is not in it, so .get() returns None."
    if "re." in reason:
        return "Pass text that does not match the pattern (e.g. 'abc' for a digits-only pattern), so the match is None."
    if "next(" in reason:
        return "Pass a collection where nothing matches the condition, so next(..., None) returns None."
    return f"Make the call that sets {name} return None (for example with input that has no matching result)."


def _guard_vars(test: ast.AST, positive: bool) -> set[str]:
    """Variable names proven non-None by a test, in the given polarity."""
    found: set[str] = set()
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And if positive else ast.Or):
        for value in test.values:
            found |= _guard_vars(value, positive)
        return found
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _guard_vars(test.operand, not positive)
    if isinstance(test, ast.Name):
        if positive:
            found.add(test.id)
        return found
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op = test.ops[0]
        left, right = test.left, test.comparators[0]
        var_node = None
        if isinstance(left, ast.Name) and _is_none_const(right):
            var_node = left
        elif isinstance(right, ast.Name) and _is_none_const(left):
            var_node = right
        if var_node is not None:
            is_is = isinstance(op, ast.Is)
            is_isnot = isinstance(op, ast.IsNot)
            if (positive and is_isnot) or (not positive and is_is):
                found.add(var_node.id)
    return found


def _is_early_exit_guard(stmt: ast.If) -> set[str]:
    """Vars guarded after `if not x: return/raise` style statements."""
    if not stmt.body or not isinstance(stmt.body[-1], (ast.Return, ast.Raise)):
        return set()
    return _guard_vars(stmt.test, positive=False)


class _ScopeAnalyzer:
    """Walk one scope in statement order, recording unsafe None accesses."""

    def __init__(self, none_funcs: set[str], segment: Callable) -> None:  # type: ignore[type-arg]
        self.none_funcs = none_funcs
        self.segment = segment
        self.accesses: list[NoneAccess] = []
        self._seen: set[tuple[int, str]] = set()

    # -- expression scanning -------------------------------------------------
    def _scan_expr(self, node: ast.AST | None, state: _State) -> None:
        if node is None:
            return
        for child in ast.walk(node):
            if isinstance(child, (ast.Attribute, ast.Subscript)):
                value = child.value
                # Direct chain: re.match(...).group() / users.get(k)[...]
                if isinstance(value, ast.Call):
                    reason = none_return_reason(value, self.none_funcs)
                    if reason:
                        self._record(child, None, None, reason, 0.95)
                elif isinstance(value, ast.Name):
                    if value.id in state.none_vars and value.id not in state.guarded:
                        assign_line, reason, conf = state.none_vars[value.id]
                        self._record(child, value.id, assign_line, reason, conf)

    def _record(
        self, node: ast.Attribute | ast.Subscript, var: str | None,
        assign_line: int | None, reason: str, confidence: float,
    ) -> None:
        key = (node.lineno, var or self.segment(node))
        if key in self._seen:
            return
        self._seen.add(key)
        self.accesses.append(
            NoneAccess(
                line=node.lineno,
                endLine=getattr(node, "end_lineno", None),
                var=var,
                expr=self.segment(node),
                assignLine=assign_line if assign_line is not None else node.lineno,
                reason=reason,
                confidence=confidence,
                proofInput=_proof_for(reason, var),
            )
        )

    # -- statement walking ---------------------------------------------------
    def process_body(self, stmts: list[ast.stmt], state: _State) -> None:
        """Process statements in order, updating None/guard state."""
        for stmt in stmts:
            self._process_stmt(stmt, state)

    def _process_stmt(self, stmt: ast.stmt, state: _State) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # separate scope; handled by caller
        if isinstance(stmt, ast.If):
            self._scan_expr(stmt.test, state)
            body_state = _State(dict(state.none_vars), state.guarded | _guard_vars(stmt.test, True))
            self.process_body(stmt.body, body_state)
            else_state = _State(dict(state.none_vars), state.guarded | _guard_vars(stmt.test, False))
            self.process_body(stmt.orelse, else_state)
            state.guarded |= _is_early_exit_guard(stmt)
            return
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            value = stmt.value
            self._scan_expr(value, state)
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            reason = none_return_reason(value, self.none_funcs) if value is not None else None
            for target in targets:
                for name_node in ast.walk(target):
                    if isinstance(name_node, ast.Name) and isinstance(name_node.ctx, ast.Store):
                        if reason:
                            state.none_vars[name_node.id] = (stmt.lineno, reason, _NONE_CALL_CONFIDENCE)
                            state.guarded.discard(name_node.id)
                        elif isinstance(value, ast.Name) and value.id in state.none_vars:
                            # propagation: y = x where x may be None
                            a_line, a_reason, _ = state.none_vars[value.id]
                            state.none_vars[name_node.id] = (a_line, a_reason, 0.7)
                            state.guarded.discard(name_node.id)
                        else:
                            state.none_vars.pop(name_node.id, None)
                            state.guarded.discard(name_node.id)
            return
        if isinstance(stmt, ast.AugAssign):
            self._scan_expr(stmt.value, state)
            return
        # Generic: scan expressions, recurse into nested statement lists.
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self._scan_expr(child, state)
            elif isinstance(child, ast.stmt):
                self._process_stmt(child, state)
            elif isinstance(child, ast.ExceptHandler):
                self.process_body(child.body, state)
            elif isinstance(child, (ast.With,)):
                self.process_body(child.body, state)


def find_none_accesses(tree: ast.Module, source: str) -> list[NoneAccess]:
    """Find all unsafe maybe-None accesses in a parsed module."""
    lines = source.splitlines()

    def segment(node: ast.AST) -> str:
        try:
            text = ast.get_source_segment(source, node)
        except Exception:  # noqa: BLE001
            text = None
        if text:
            return text.strip().splitlines()[0][:80]
        if 1 <= getattr(node, "lineno", 0) <= len(lines):
            return lines[node.lineno - 1].strip()[:80]  # type: ignore[attr-defined]
        return "<expression>"

    none_funcs = collect_none_returning_functions(tree)
    analyzer = _ScopeAnalyzer(none_funcs, segment)
    # Module scope, then each function scope independently.
    analyzer.process_body(tree.body, _State())
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            analyzer.process_body(node.body, _State())
    return analyzer.accesses
