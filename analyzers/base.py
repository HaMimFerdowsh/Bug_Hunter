"""Rule base infrastructure: registry decorator and Finding builder."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Literal

from models import EvidenceStep, Finding

Severity = Literal["error", "warning", "info"]


@dataclass
class RuleMeta:
    """Metadata plus callable for one registered rule."""

    ruleId: str
    title: str
    severity: str
    language: str
    description: str
    enabledByDefault: bool = True
    func: Callable | None = field(default=None, repr=False)


RULE_REGISTRY: list[RuleMeta] = []


def register_rule(
    ruleId: str,
    title: str,
    severity: str,
    language: str,
    description: str,
    enabledByDefault: bool = True,
) -> Callable:
    """Decorator: register a rule function in RULE_REGISTRY."""

    def decorator(func: Callable) -> Callable:
        RULE_REGISTRY.append(
            RuleMeta(ruleId, title, severity, language, description, enabledByDefault, func)
        )
        return func

    return decorator


def make_finding(
    ruleId: str,
    severity: Severity,
    title: str,
    explanation: str,
    suggestion: str,
    *,
    line: int | None = None,
    endLine: int | None = None,
    explanationBn: str | None = None,
    fixedCode: str | None = None,
    debugQuestion: str | None = None,
    confidence: float = 0.8,
    disproveIf: str | None = None,
    evidence: list[EvidenceStep] | None = None,
    proofInput: str | None = None,
    source: Literal["rule", "ai"] = "rule",
) -> Finding:
    """Build a Finding with sensible defaults."""
    return Finding(
        line=line,
        endLine=endLine,
        severity=severity,
        title=title,
        explanation=explanation,
        explanationBn=explanationBn,
        suggestion=suggestion,
        fixedCode=fixedCode,
        debugQuestion=debugQuestion,
        ruleId=ruleId,
        confidence=max(0.0, min(1.0, confidence)),
        disproveIf=disproveIf,
        evidence=evidence or [],
        proofInput=proofInput,
        source=source,
    )


def run_registered_rules(
    language: str,
    enabledRules: list[str] | None,
    invoke: Callable[[RuleMeta], list[Finding]],
) -> tuple[list[Finding], list[str]]:
    """Run rules for a language; a crashing rule is skipped, never fatal."""
    findings: list[Finding] = []
    warnings: list[str] = []
    for meta in RULE_REGISTRY:
        if meta.language != language:
            continue
        if enabledRules is not None and meta.ruleId not in enabledRules:
            continue
        if enabledRules is None and not meta.enabledByDefault:
            continue
        try:
            findings.extend(invoke(meta))
        except Exception as exc:  # noqa: BLE001 - isolation is the point
            warnings.append(f"Rule {meta.ruleId} failed and was skipped: {exc}")
    findings.sort(key=lambda f: (f.line if f.line is not None else 10**9, f.ruleId))
    return findings, warnings
