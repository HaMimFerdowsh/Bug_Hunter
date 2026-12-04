"""Pydantic v2 data models for BugBounty."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field


def _uuid() -> str:
    """Return a new uuid string."""
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    """Return current UTC datetime."""
    return datetime.now(timezone.utc)


class EvidenceStep(BaseModel):
    """One step in an evidence trail."""

    line: int
    note: str


class Finding(BaseModel):
    """A single review suggestion (never proof of a bug)."""

    id: str = Field(default_factory=_uuid)
    line: int | None = None
    endLine: int | None = None
    severity: Literal["error", "warning", "info"]
    title: str
    explanation: str
    explanationBn: str | None = None
    suggestion: str
    fixedCode: str | None = None
    debugQuestion: str | None = None
    ruleId: str
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    disproveIf: str | None = None
    evidence: list[EvidenceStep] = Field(default_factory=list)
    proofInput: str | None = None
    source: Literal["rule", "ai"] = "rule"
    status: Literal["open", "resolved", "dismissed"] = "open"


class ReviewSummary(BaseModel):
    """Counts by severity."""

    errors: int = 0
    warnings: int = 0
    info: int = 0


class Review(BaseModel):
    """A complete review result."""

    id: str = Field(default_factory=_uuid)
    language: str
    sourceCode: str
    createdAt: datetime = Field(default_factory=_utcnow)
    findings: list[Finding] = Field(default_factory=list)
    score: int = 100
    summary: ReviewSummary = Field(default_factory=ReviewSummary)
    warnings: list[str] = Field(default_factory=list)


class RuleInfo(BaseModel):
    """Public description of one rule."""

    ruleId: str
    title: str
    severity: Literal["error", "warning", "info"]
    language: str
    description: str
    enabledByDefault: bool = True


class ReviewRequest(BaseModel):
    """Request for rule-based review."""

    language: str
    sourceCode: str
    enabledRules: list[str] | None = None


class DiffReviewRequest(BaseModel):
    """Request for diff review."""

    language: str
    oldCode: str
    newCode: str


class AiReviewRequest(BaseModel):
    """Request for AI review (consent mandatory)."""

    language: str
    sourceCode: str
    consent: bool = False


class DiffReviewResponse(BaseModel):
    """Result of comparing two revisions."""

    fixed: list[Finding] = Field(default_factory=list)
    introduced: list[Finding] = Field(default_factory=list)
    unchanged: list[Finding] = Field(default_factory=list)
    summary: str = ""
    oldScore: int = 100
    newScore: int = 100
    warnings: list[str] = Field(default_factory=list)


class RedactPreviewRequest(BaseModel):
    """Request to preview redaction."""

    sourceCode: str


class RedactPreviewResponse(BaseModel):
    """Redacted code plus how many secrets were masked."""

    redactedCode: str
    redactionCount: int
