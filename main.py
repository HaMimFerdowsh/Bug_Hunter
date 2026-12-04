"""BugBounty API: rule-based, diff, redaction-preview and AI code review.

Safety: user code is only parsed (ast.parse), never executed. Source code
is never logged. AI review requires explicit consent and redacts first.
"""
from __future__ import annotations

import os

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from analyzers.redaction import redact_code
from models import (
    AiReviewRequest,
    DiffReviewRequest,
    DiffReviewResponse,
    RedactPreviewRequest,
    RedactPreviewResponse,
    Review,
    ReviewRequest,
    RuleInfo,
)
from registry import all_rules, get_analyzer, normalize_language, supported_languages
from services.ai_review import AiNotConfiguredError, request_ai_review
from services.diff_review import diff_findings
from services.scoring import compute_score, summarize

MAX_CODE_LENGTH = 20_000

app = FastAPI(title="BugBounty - The Code Review Detective", version="1.0.0")

_origins = [
    o.strip()
    for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _check_length(code: str) -> None:
    """Reject oversized snippets with 413."""
    if len(code) > MAX_CODE_LENGTH:
        raise HTTPException(
            status_code=413,
            detail=f"Code is too long ({len(code)} characters). The limit is {MAX_CODE_LENGTH} characters.",
        )


def _analyzer_or_400(language: str):
    """Return the analyzer for a language or raise a clear 400."""
    analyzer = get_analyzer(language)
    if analyzer is None:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported language '{language}'. Supported languages: {', '.join(supported_languages())}.",
        )
    return analyzer


def _make_review(language: str, source: str, findings, warnings) -> Review:
    """Assemble a Review with score and summary. Never logs source code."""
    return Review(
        language=normalize_language(language),
        sourceCode=source,
        findings=findings,
        score=compute_score(findings),
        summary=summarize(findings),
        warnings=warnings,
    )


@app.get("/health")
def health() -> dict:
    """Liveness check."""
    return {"status": "ok", "supportedLanguages": supported_languages()}


@app.get("/rules", response_model=list[RuleInfo])
def rules() -> list[RuleInfo]:
    """List every registered rule."""
    return all_rules()


@app.post("/review", response_model=Review)
def review(req: ReviewRequest) -> Review:
    """Run rule-based analysis via the language registry."""
    _check_length(req.sourceCode)
    analyzer = _analyzer_or_400(req.language)
    findings, warnings = analyzer(req.sourceCode, req.enabledRules)
    return _make_review(req.language, req.sourceCode, findings, warnings)


@app.post("/review/diff", response_model=DiffReviewResponse)
def review_diff(req: DiffReviewRequest) -> DiffReviewResponse:
    """Compare findings between old and new code."""
    _check_length(req.oldCode)
    _check_length(req.newCode)
    analyzer = _analyzer_or_400(req.language)
    old_findings, old_warnings = analyzer(req.oldCode, None)
    new_findings, new_warnings = analyzer(req.newCode, None)
    return diff_findings(old_findings, new_findings, warnings=old_warnings + new_warnings)


@app.post("/redact/preview", response_model=RedactPreviewResponse)
def redact_preview(req: RedactPreviewRequest) -> RedactPreviewResponse:
    """Show exactly what would be sent to an AI service after redaction."""
    _check_length(req.sourceCode)
    redacted, count = redact_code(req.sourceCode)
    return RedactPreviewResponse(redactedCode=redacted, redactionCount=count)


@app.post("/review/ai", response_model=Review)
async def review_ai(req: AiReviewRequest) -> Review:
    """AI review: consent required, secrets redacted first, source='ai'."""
    if req.consent is not True:
        raise HTTPException(
            status_code=400,
            detail="AI review requires explicit consent. Send \"consent\": true to allow your (redacted) code to be sent to the AI service.",
        )
    _check_length(req.sourceCode)
    _analyzer_or_400(req.language)  # validates language; AI itself is language-agnostic
    redacted, _count = redact_code(req.sourceCode)
    try:
        findings, warnings = await request_ai_review(normalize_language(req.language), redacted)
    except AiNotConfiguredError:
        raise HTTPException(status_code=503, detail="AI review is not configured")
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="AI service could not be reached. Please try again later.")
    return _make_review(req.language, req.sourceCode, findings, warnings)
