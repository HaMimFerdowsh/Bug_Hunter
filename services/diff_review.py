"""Diff review: classify findings as fixed / introduced / unchanged."""
from __future__ import annotations

import re

from models import DiffReviewResponse, Finding
from services.scoring import compute_score


def _key(f: Finding) -> tuple[str, str]:
    """Identity of a finding across revisions: ruleId + normalized message."""
    message = re.sub(r"[^a-z0-9]+", " ", f"{f.title} {f.explanation}".lower()).strip()
    # Normalize volatile bits (quoted names / numbers vary) lightly.
    message = re.sub(r"\b\d+\b", "#", message)
    return (f.ruleId, message)


def diff_findings(
    old: list[Finding], new: list[Finding], warnings: list[str] | None = None
) -> DiffReviewResponse:
    """Compare old vs new findings and build a human-readable summary."""
    old_by_key: dict[tuple[str, str], Finding] = {}
    for f in old:
        old_by_key.setdefault(_key(f), f)
    new_by_key: dict[tuple[str, str], Finding] = {}
    for f in new:
        new_by_key.setdefault(_key(f), f)

    fixed = [f for k, f in old_by_key.items() if k not in new_by_key]
    introduced = [f for k, f in new_by_key.items() if k not in old_by_key]
    unchanged = [f for k, f in new_by_key.items() if k in old_by_key]

    if not old and not new:
        summary = "No findings in either version. Nice and clean."
    elif not introduced and not fixed:
        summary = f"No change in findings: {len(unchanged)} finding(s) remain."
    else:
        parts: list[str] = []
        if fixed:
            parts.append(f"{len(fixed)} fixed")
        if introduced:
            parts.append(f"{len(introduced)} newly introduced")
        if unchanged:
            parts.append(f"{len(unchanged)} unchanged")
        summary = "Diff review: " + ", ".join(parts) + "."

    return DiffReviewResponse(
        fixed=fixed, introduced=introduced, unchanged=unchanged,
        summary=summary, oldScore=compute_score(old), newScore=compute_score(new),
        warnings=warnings or [],
    )
