"""Pattern-based C/C++ rules (C001-C005). Operates on stripped text only."""
from __future__ import annotations

import re

from analyzers.base import make_finding, register_rule, run_registered_rules
from models import Finding


def strip_comments_and_strings(source: str) -> str:
    """Blank out comments and string/char literals, preserving newlines/line numbers."""
    out: list[str] = []
    i, n = 0, len(source)
    state = "code"  # code | line_comment | block_comment | string | char
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line_comment"; out.append("  "); i += 2; continue
            if ch == "/" and nxt == "*":
                state = "block_comment"; out.append("  "); i += 2; continue
            if ch == '"':
                state = "string"; out.append(" "); i += 1; continue
            if ch == "'":
                state = "char"; out.append(" "); i += 1; continue
            out.append(ch); i += 1; continue
        if state == "line_comment":
            if ch == "\n":
                state = "code"; out.append("\n")
            else:
                out.append(" ")
            i += 1; continue
        if state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"; out.append("  "); i += 2; continue
            out.append("\n" if ch == "\n" else " "); i += 1; continue
        # string or char
        quote = '"' if state == "string" else "'"
        if ch == "\\" and i + 1 < n:
            out.append("  "); i += 2; continue
        if ch == quote:
            state = "code"; out.append(" "); i += 1; continue
        out.append("\n" if ch == "\n" else " "); i += 1; continue
    return "".join(out)


def _line_of(source: str, pos: int) -> int:
    """1-based line number for a character offset."""
    return source.count("\n", 0, pos) + 1


def _functions(code: str) -> list[tuple[int, int, str]]:
    """Return (start, end, body) spans for brace-delimited function-like blocks."""
    spans: list[tuple[int, int, str]] = []
    for m in re.finditer(r"[A-Za-z_][\w\s\*]*\([^;{}]*\)\s*\{", code):
        start = m.end() - 1
        depth, i = 0, start
        while i < len(code):
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        spans.append((m.start(), i, code[start:i + 1]))
    return spans


@register_rule("C001", "gets() usage", "error", "c",
               "gets() cannot limit how much it reads and can overflow the buffer.")
@register_rule("C001", "gets() usage", "error", "cpp",
               "gets() cannot limit how much it reads and can overflow the buffer.")
def _c001(code: str, source: str) -> list[Finding]:
    """Flag gets() calls."""
    return [make_finding(
        "C001", "error", "gets() usage (buffer overflow)",
        "`gets()` keeps reading until a newline with no way to say 'stop, the box is full'. "
        "If the input is longer than your buffer, it writes past the end and corrupts memory - "
        "like pouring a bucket of water into a small glass and flooding the table.",
        "Use `fgets(buf, sizeof buf, stdin)` instead, which knows the buffer size.",
        line=_line_of(code, m.start()),
        explanationBn="`gets()` বাফারের আকার জানে না, তাই বড় ইনপুটে মেমরি নষ্ট হতে পারে। `fgets()` ব্যবহার করুন।",
        fixedCode="fgets(buf, sizeof(buf), stdin);",
        debugQuestion="How long can the input line be, and what happens if it is longer than your buffer?",
        confidence=0.95,
        disproveIf="This match is not a real call (it was inside a comment or string, which are stripped before checking).",
    ) for m in re.finditer(r"\bgets\s*\(", code)]


@register_rule("C002", "malloc result used without NULL check", "error", "c",
               "malloc/calloc can return NULL; using the result unchecked can crash.")
@register_rule("C002", "malloc result used without NULL check", "error", "cpp",
               "malloc/calloc can return NULL; using the result unchecked can crash.")
def _c002(code: str, source: str) -> list[Finding]:
    """Flag malloc/calloc results dereferenced before a NULL check."""
    findings: list[Finding] = []
    alloc_re = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc)\s*\(")
    for m in alloc_re.finditer(code):
        var = m.group(1)
        rest = code[m.end():]
        use = re.search(rf"(?:\*\s*{re.escape(var)}\b|\b{re.escape(var)}\s*(?:->|\[)|\bmemcpy\s*\([^,]*\b{re.escape(var)}\b)", rest)
        if not use:
            continue
        between = rest[:use.start()]
        checked = re.search(
            rf"\bif\s*\([^)]*(?:{re.escape(var)}\s*(?:==|!=)\s*NULL|!\s*{re.escape(var)}\b|\b{re.escape(var)}\b\s*\))",
            between,
        ) or re.search(rf"\b{re.escape(var)}\s*(?:==|!=)\s*NULL", between)
        if checked:
            continue
        findings.append(make_finding(
            "C002", "error", "malloc/calloc result used without a NULL check",
            f"`{var}` comes from malloc/calloc, which returns NULL when memory runs out. "
            "Using it without checking is like stepping onto a bridge without checking it exists - "
            "the program can crash immediately.",
            f"Check right after allocating:\n\nif ({var} == NULL) {{ /* handle out-of-memory */ return; }}",
            line=_line_of(code, m.end() + use.start()),
            explanationBn=f"`{var}` ব্যবহারের আগে `NULL` কিনা যাচাই করা হয়নি। malloc ব্যর্থ হলে এটি NULL হতে পারে।",
            fixedCode=f"if ({var} == NULL) {{ return; }}",
            debugQuestion="What happens in this program if malloc fails and returns NULL?",
            confidence=0.85,
            disproveIf=f"A NULL check for {var} exists on every path before this use that this simple pattern scan missed.",
        ))
    return findings


@register_rule("C003", "Possible memory leak", "warning", "c",
               "Memory is allocated with malloc/calloc but never freed in the same function.")
@register_rule("C003", "Possible memory leak", "warning", "cpp",
               "Memory is allocated with malloc/calloc but never freed in the same function.")
def _c003(code: str, source: str) -> list[Finding]:
    """Flag allocations with no matching free() in the same function."""
    findings: list[Finding] = []
    spans = _functions(code) or [(0, len(code), code)]
    alloc_re = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc)\s*\(")
    for start, _end, body in spans:
        for m in alloc_re.finditer(body):
            var = m.group(1)
            if re.search(rf"\bfree\s*\(\s*{re.escape(var)}\s*\)", body):
                continue
            findings.append(make_finding(
                "C003", "warning", "malloc without a matching free (possible memory leak)",
                f"Memory given to `{var}` is never freed in this function. Each call borrows a little "
                "more memory and never returns it - like borrowing library books forever until the shelf is empty.",
                f"Call `free({var});` when you are done, on every exit path.",
                line=_line_of(code, start + m.start()),
                explanationBn=f"`{var}`-এর মেমরি এই ফাংশনে `free()` করা হয়নি। কাজ শেষে `free({var});` করুন।",
                fixedCode=f"free({var});",
                debugQuestion=f"Who is responsible for freeing {var}, and on which exit paths could it be missed?",
                confidence=0.75,
                disproveIf=f"Ownership of {var} is transferred to the caller/another function which frees it (this rule only looks inside one function).",
            ))
    return findings


@register_rule("C004", "scanf with a non-pointer argument", "warning", "c",
               "scanf needs an address (&x); passing a plain value cannot store the input.")
@register_rule("C004", "scanf with a non-pointer argument", "warning", "cpp",
               "scanf needs an address (&x); passing a plain value cannot store the input.")
def _c004(code: str, source: str) -> list[Finding]:
    """Flag scanf args that are bare identifiers without & (excluding arrays)."""
    findings: list[Finding] = []
    arrays = set(re.findall(r"\b[A-Za-z_]\w*\s+([A-Za-z_]\w*)\s*\[", code))
    pointers = set(re.findall(r"\*\s*([A-Za-z_]\w*)\s*(?:[=;,\)\[])", code))
    for m in re.finditer(r"\bscanf\s*\(", code):
        # find matching close paren
        depth, i = 0, m.end() - 1
        while i < len(code):
            if code[i] == "(":
                depth += 1
            elif code[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        inner = code[m.end():i]
        args = [a.strip() for a in inner.split(",")]
        for arg in args[1:]:  # first arg is the (stripped) format string
            if re.fullmatch(r"[A-Za-z_]\w*", arg) and arg not in arrays and arg not in pointers:
                findings.append(make_finding(
                    "C004", "warning", "scanf argument may be missing &",
                    f"`scanf` needs to know WHERE to put the value it reads, so it needs an address like `&{arg}`. "
                    f"Passing plain `{arg}` gives it a value instead of an address - like telling a courier the "
                    "contents of a parcel but not the house address.",
                    f"Pass the address: `scanf(\"%d\", &{arg});` (arrays and pointers are exceptions).",
                    line=_line_of(code, m.start()),
                    explanationBn=f"`scanf`-এ `&{arg}` লিখতে হয়, শুধু `{arg}` লিখলে ঠিকানা পাওয়া যায় না।",
                    fixedCode=f'scanf("%d", &{arg});',
                    debugQuestion=f"Is {arg} an array or pointer already? If not, where should scanf store the value?",
                    confidence=0.7,
                    disproveIf=f"{arg} is an array, a pointer, or already an address expression.",
                ))
    return findings


@register_rule("C005", "strcpy/sprintf without bounds", "warning", "c",
               "strcpy/sprintf do not check destination size and can overflow it.")
@register_rule("C005", "strcpy/sprintf without bounds", "warning", "cpp",
               "strcpy/sprintf do not check destination size and can overflow it.")
def _c005(code: str, source: str) -> list[Finding]:
    """Flag strcpy/sprintf calls."""
    findings: list[Finding] = []
    for m in re.finditer(r"\b(strcpy|sprintf)\s*\(", code):
        func = m.group(1)
        safer = "strncpy / snprintf with sizeof(destination)" if func == "strcpy" else "snprintf with sizeof(destination)"
        findings.append(make_finding(
            "C005", "warning", f"{func} without bounds checking",
            f"`{func}` does not know how big the destination is, so a long source can write past the end "
            "and corrupt nearby memory - like copying a long essay into a tiny notebook and writing on the desk.",
            f"Use {safer}, and always leave room for the terminating '\\0'.",
            line=_line_of(code, m.start()),
            explanationBn=f"`{func}` গন্তব্যের আকার যাচাই করে না। আকারসহ নিরাপদ বিকল্প ব্যবহার করুন।",
            fixedCode="snprintf(dst, sizeof(dst), \"%s\", src);",
            debugQuestion="What is the maximum length the source can be, and is the destination always big enough?",
            confidence=0.85,
            disproveIf="Both buffers are fixed-size and you can prove the source always fits, though the bounded version is still clearer.",
        ))
    return findings


def analyze_c(source: str, enabledRules: list[str] | None = None, language: str = "c") -> tuple[list[Finding], list[str]]:
    """Run C/C++ pattern rules on comment/string-stripped code."""
    stripped = strip_comments_and_strings(source)
    # Rules are registered for both 'c' and 'cpp'; de-duplicate by ruleId for this call.
    lang = language if language in {"c", "cpp"} else "c"
    seen: set[str] = set()
    findings: list[Finding] = []
    warnings: list[str] = []

    from analyzers.base import RULE_REGISTRY
    for meta in RULE_REGISTRY:
        if meta.language != lang or meta.ruleId in seen:
            continue
        seen.add(meta.ruleId)
        if enabledRules is not None and meta.ruleId not in enabledRules:
            continue
        try:
            findings.extend(meta.func(stripped, source))  # type: ignore[misc]
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"Rule {meta.ruleId} failed and was skipped: {exc}")
    findings.sort(key=lambda f: (f.line if f.line is not None else 10**9, f.ruleId))
    return findings, warnings
