"""AST-based Python rules (PY001-PY009). User code is parsed, never executed."""
from __future__ import annotations

import ast

from analyzers.base import make_finding, register_rule, run_registered_rules
from analyzers.dataflow import find_none_accesses
from models import EvidenceStep, Finding

_SECRET_WORDS = ("password", "secret", "api_key", "apikey", "token")


# ---------------------------------------------------------------- PY001
@register_rule("PY001", "Unused variable", "warning", "python",
               "A variable is assigned in a function but never read.")
def _py001(tree: ast.Module, source: str) -> list[Finding]:
    """Flag names assigned in a function but never loaded."""
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        assigned: dict[str, int] = {}
        read: set[str] = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                if isinstance(child.ctx, ast.Load):
                    read.add(child.id)
                elif isinstance(child.ctx, ast.Store) and child.id not in assigned:
                    assigned[child.id] = child.lineno
        arg_names = {a.arg for a in node.args.args + node.args.kwonlyargs}
        if node.args.vararg:
            arg_names.add(node.args.vararg.arg)
        if node.args.kwarg:
            arg_names.add(node.args.kwarg.arg)
        for name, line in assigned.items():
            if name in read or name in arg_names or name.startswith("_"):
                continue
            findings.append(make_finding(
                "PY001", "warning", f"Unused variable '{name}'",
                f"The variable '{name}' is given a value but that value is never used anywhere. "
                "Like buying an ingredient and never cooking with it, this usually means you forgot "
                "to use it, or leftover code that can be removed to keep things clear.",
                f"Either use '{name}' where you meant to, or delete the line if it is leftover code.",
                line=line, explanationBn=f"'{name}' ভেরিয়েবলে মান রাখা হয়েছে কিন্তু কোথাও ব্যবহার করা হয়নি। হয় এটি ব্যবহার করুন, নয়তো লাইনটি মুছে ফেলুন।",
                fixedCode=f"# remove the unused line, or use {name} where you intended",
                debugQuestion=f"Did you mean to use '{name}' somewhere later in this function?",
                confidence=0.85,
                disproveIf=f"'{name}' is used somewhere (for example via globals() or debugging) that static reading cannot see.",
            ))
    return findings


# ---------------------------------------------------------------- PY002
@register_rule("PY002", "Possible None access", "error", "python",
               "A value that may be None is used as if it always exists.")
def _py002(tree: ast.Module, source: str) -> list[Finding]:
    """Flag attribute/subscript use of maybe-None values (see dataflow.py)."""
    findings: list[Finding] = []
    for access in find_none_accesses(tree, source):
        label = f"'{access.var}'" if access.var else "This result"
        evidence = [
            EvidenceStep(line=access.assignLine or access.line,
                         note=f"Here {label} may become None because {access.reason}."),
            EvidenceStep(line=access.line,
                         note=f"Here {access.expr} is used as if it can never be None."),
        ]
        if access.var:
            suggestion = (
                f"Check for None before using it:\n\n"
                f"if {access.var} is None:\n    # handle the missing case here\n"
                f"    return\n# now it is safe to use {access.var}"
            )
            fixed = f"if {access.var} is not None:\n    # use {access.var} here"
        else:
            suggestion = ("Store the result in a variable first, check `is not None`, "
                          "and only then use it.")
            fixed = "result = ...  # the call that may return None\nif result is not None:\n    # use result here"
        findings.append(make_finding(
            "PY002", "error", "Possible None access",
            f"{label} might be None, but the code uses it as if it always exists. "
            "If it really is None, Python will crash with AttributeError/TypeError. "
            "Think of it like opening a box expecting a gift: if the box is empty, there is nothing to open.",
            suggestion,
            line=access.line, endLine=access.endLine,
            explanationBn="এই মানটি None হতে পারে, কিন্তু কোড ধরে নিচ্ছে এটি সবসময় আছে। আগে `is not None` দিয়ে যাচাই করুন।",
            fixedCode=fixed,
            debugQuestion="What happens if this value is None on this line?",
            confidence=access.confidence,
            disproveIf="You can show the value can never be None here (for example the key/pattern always matches, or a check happens earlier that this analysis missed).",
            evidence=evidence, proofInput=access.proofInput,
        ))
    return findings


# ---------------------------------------------------------------- PY003
@register_rule("PY003", "Bare or empty except", "warning", "python",
               "An except block that catches everything or does nothing hides real errors.")
def _py003(tree: ast.Module, source: str) -> list[Finding]:
    """Flag bare `except:` and `except ...: pass`."""
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            bare = node.type is None
            empty = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
            if bare or empty:
                kind = "bare `except:`" if bare else "an except block that only does `pass`"
                findings.append(make_finding(
                    "PY003", "warning", "Bare or empty except",
                    f"This uses {kind}, so any error that happens will be silently hidden. "
                    "It is like unplugging a smoke alarm: the fire is still there, you just cannot hear it. "
                    "Debugging becomes very hard because the real error message disappears.",
                    "Catch the specific error you expect (e.g. `except ValueError:`) and at least log or handle it.",
                    line=node.lineno,
                    explanationBn="এই except সব ত্রুটি চুপচাপ লুকিয়ে ফেলে। কোন নির্দিষ্ট ত্রুটি আশা করছেন তা লিখুন এবং অন্তত লগ করুন।",
                    fixedCode="except ValueError as e:\n    print(f\"Something went wrong: {e}\")",
                    debugQuestion="If an error happens inside this try block, how would you ever find out about it?",
                    confidence=0.9,
                    disproveIf="This is a deliberate, documented catch-all at a top-level boundary that logs the error elsewhere.",
                ))
    return findings


# ---------------------------------------------------------------- PY004
@register_rule("PY004", "eval/exec usage", "error", "python",
               "eval() or exec() runs text as code and is dangerous with untrusted input.")
def _py004(tree: ast.Module, source: str) -> list[Finding]:
    """Flag calls to eval() / exec()."""
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            findings.append(make_finding(
                "PY004", "error", f"{node.func.id}() usage",
                f"`{node.func.id}()` turns text into running code. If any of that text comes from a user, "
                "they can run anything they want on your system - like handing a stranger the keys to your house.",
                "Avoid eval/exec. Use a parser instead, e.g. `ast.literal_eval()` for simple values, or a dict of allowed functions.",
                line=node.lineno,
                explanationBn="`eval/exec` লেখাকে কোড হিসেবে চালায়। ব্যবহারকারীর লেখা এতে গেলে তা বিপজ্জনক। পরিবর্তে `ast.literal_eval()` ব্যবহার করুন।",
                fixedCode="import ast\nvalue = ast.literal_eval(text)  # safe for literals",
                debugQuestion="Where does the text passed to this call come from - could a user control it?",
                confidence=0.95,
                disproveIf="The input is a fixed constant fully controlled by you and never influenced by outside data (still consider safer alternatives).",
            ))
    return findings


# ---------------------------------------------------------------- PY005
@register_rule("PY005", "Mutable default argument", "warning", "python",
               "A list/dict/set default is shared between every call of the function.")
def _py005(tree: ast.Module, source: str) -> list[Finding]:
    """Flag mutable default argument values."""
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
            for default in defaults:
                mutable = isinstance(default, (ast.List, ast.Dict, ast.Set)) or (
                    isinstance(default, ast.Call) and isinstance(default.func, ast.Name)
                    and default.func.id in {"list", "dict", "set"}
                )
                if mutable:
                    findings.append(make_finding(
                        "PY005", "warning", "Mutable default argument",
                        "This default value is created only once and shared by every call. "
                        "If the function changes it, the next call sees the old changes - like a shared "
                        "notebook that every visitor keeps writing in instead of getting a fresh page.",
                        "Use None as the default and create a fresh value inside the function.",
                        line=node.lineno,
                        explanationBn="এই ডিফল্ট মান সব কলে ভাগাভাগি হয়। `None` ডিফল্ট দিয়ে ফাংশনের ভিতরে নতুন মান তৈরি করুন।",
                        fixedCode="def f(items=None):\n    if items is None:\n        items = []",
                        debugQuestion="What happens if this function is called twice and the first call modifies the default?",
                        confidence=0.9,
                        disproveIf="The function never mutates this argument and sharing it is intentional.",
                    ))
                    break
    return findings


# ---------------------------------------------------------------- PY006
@register_rule("PY006", "Hardcoded secret", "error", "python",
               "A password/secret/token is written directly in the source code.")
def _py006(tree: ast.Module, source: str) -> list[Finding]:
    """Flag secret-looking names assigned a non-empty string literal (value never shown)."""
    findings: list[Finding] = []

    def check(targets: list[ast.expr], value: ast.expr | None, line: int) -> None:
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value):
            return
        for target in targets:
            for name_node in ast.walk(target):
                if isinstance(name_node, ast.Name) and any(w in name_node.id.lower() for w in _SECRET_WORDS):
                    findings.append(make_finding(
                        "PY006", "error", "Hardcoded secret",
                        "A secret value is written directly in the code. Anyone who can read the code "
                        "(including anyone it is shared with or committed for) gets the secret too. "
                        "The actual value is not shown in this report on purpose.",
                        "Move secrets to environment variables and read them with os.environ.",
                        line=line,
                        explanationBn="কোডে সরাসরি গোপন মান লেখা আছে। এটি environment variable-এ রাখুন।",
                        fixedCode="import os\napi_key = os.environ[\"API_KEY\"]",
                        debugQuestion="Who else can read this file, now or after it is shared/committed?",
                        confidence=0.9,
                        disproveIf="This is a fake placeholder value used only for local examples/tests.",
                    ))
                    return

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            check(node.targets, node.value, node.lineno)
        elif isinstance(node, ast.AnnAssign):
            check([node.target], node.value, node.lineno)
    return findings


# ---------------------------------------------------------------- PY007
@register_rule("PY007", "Syntax error", "error", "python",
               "Python could not parse the code at all; reported before other rules run.")
def _py007(tree: ast.Module, source: str) -> list[Finding]:
    """Placeholder: real PY007 findings are produced in analyze_python on SyntaxError."""
    return []


# ---------------------------------------------------------------- PY008
@register_rule("PY008", "Unreachable code", "warning", "python",
               "Code after return/raise in the same block can never run.")
def _py008(tree: ast.Module, source: str) -> list[Finding]:
    """Flag statements after return/raise in the same block."""
    findings: list[Finding] = []
    seen_lines: set[int] = set()

    def check_block(stmts: list[ast.stmt]) -> None:
        for i, stmt in enumerate(stmts[:-1]):
            if isinstance(stmt, (ast.Return, ast.Raise)):
                nxt = stmts[i + 1]
                if nxt.lineno not in seen_lines:
                    seen_lines.add(nxt.lineno)
                    findings.append(make_finding(
                        "PY008", "warning", "Unreachable code",
                        "This line comes right after a `return` or `raise`, so the function has already "
                        "finished and this line can never run. It is like instructions written after "
                        "'the end' of a recipe - nobody will ever reach them.",
                        "Move this code before the return/raise, or delete it if it is leftover.",
                        line=nxt.lineno,
                        explanationBn="এই লাইনটি `return` বা `raise`-এর পরে আছে, তাই এটি কখনো চলবে না।",
                        debugQuestion="Did you expect this line to run? What would have to change for it to be reached?",
                        confidence=0.95,
                    ))
                break

    for node in ast.walk(tree):
        for attr in ("body", "orelse", "finalbody"):
            block = getattr(node, attr, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                check_block(block)
    return findings


# ---------------------------------------------------------------- PY009
@register_rule("PY009", "Comparison to None with ==", "info", "python",
               "Use `is None` / `is not None` instead of == / != with None.")
def _py009(tree: ast.Module, source: str) -> list[Finding]:
    """Flag == / != comparisons against None."""
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            operands = [node.left] + list(node.comparators)
            if any(_is_none(o) for o in operands) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                findings.append(make_finding(
                    "PY009", "info", "Comparison to None with ==",
                    "Comparing to None with `==` asks 'are these equal?', but `is` asks 'is this exactly "
                    "the None object?' - which is what you mean, is faster, and cannot be tricked by "
                    "objects that pretend to equal everything.",
                    "Replace `== None` with `is None` and `!= None` with `is not None`.",
                    line=node.lineno,
                    explanationBn="None-এর সাথে তুলনা করতে `==`-এর বদলে `is None` ব্যবহার করুন।",
                    fixedCode="if value is None:\n    ...",
                    confidence=0.9,
                ))
    return findings


def _is_none(node: ast.expr) -> bool:
    """Return True if node is literal None."""
    return isinstance(node, ast.Constant) and node.value is None


# ---------------------------------------------------------------- entry point
def analyze_python(source: str, enabledRules: list[str] | None = None) -> tuple[list[Finding], list[str]]:
    """Parse (never execute) Python source and run all PY rules."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        line = exc.lineno or 1
        finding = make_finding(
            "PY007", "error", "Syntax error",
            f"Python could not understand this code: {exc.msg}. Python reads code much like a person "
            "reads a sentence - one misplaced symbol is like a missing full stop that makes the whole "
            "sentence confusing. Look at the line shown and the one just before it.",
            "Fix the spelling/punctuation on the reported line, then run the review again.",
            line=line,
            explanationBn=f"Python কোডটি বুঝতে পারেনি: {exc.msg}। দেখানো লাইনটি ও তার আগের লাইনটি ভালো করে দেখুন।",
            debugQuestion="What is the last line Python understood correctly before this one?",
            confidence=1.0,
        )
        # PY007 respects enabledRules filtering too.
        if enabledRules is not None and "PY007" not in enabledRules:
            return [], []
        return [finding], []
    return run_registered_rules(
        "python", enabledRules, lambda meta: meta.func(tree, source)  # type: ignore[misc]
    )
