"""Scoring: score = 100 - 15*errors - 5*warnings - 1*info, minimum 0 (open findings only)."""
from __future__ import annotations

from models import Finding, ReviewSummary


def summarize(findings: list[Finding]) -> ReviewSummary:
    """Count open findings by severity."""
    summary = ReviewSummary()
    for f in findings:
        if f.status != "open":
            continue
        if f.severity == "error":
            summary.errors += 1
        elif f.severity == "warning":
            summary.warnings += 1
        else:
            summary.info += 1
    return summary


def compute_score(findings: list[Finding]) -> int:
    """Compute the 0-100 score from open findings."""
    s = summarize(findings)
    return max(0, 100 - 15 * s.errors - 5 * s.warnings - 1 * s.info)
