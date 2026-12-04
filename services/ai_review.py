"""AI review service: provider-agnostic (OpenAI-compatible) via httpx.

Keys come only from environment variables. Code must be redacted by the
caller before it reaches this module. Findings are suggestions, not proof.
"""
from __future__ import annotations

import json
import os
import re

import httpx
from pydantic import ValidationError

from models import Finding

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"

PROMPT_TEMPLATE = """You are a kind code-review helper for beginner programmers.
Review the following {language} code and return ONLY a JSON array (no markdown, no prose).
Each item must match this shape:
{{"line": int|null, "endLine": int|null, "severity": "error"|"warning"|"info",
  "title": str, "explanation": str (simple English, WHY it is a problem),
  "explanationBn": str|null, "suggestion": str, "fixedCode": str|null,
  "debugQuestion": str|null, "ruleId": "AI001", "confidence": number 0..1,
  "disproveIf": str|null, "evidence": [{{"line": int, "note": str}}], "proofInput": str|null}}
Important: findings are suggestions, never proof of a bug. If unsure, say so via low confidence.
If there are no findings, return [].

Code:
```
{code}
```"""


class AiNotConfiguredError(Exception):
    """Raised when no AI API key is configured."""


def is_configured() -> bool:
    """Return True if an AI API key is present in the environment."""
    return bool(os.environ.get("AI_API_KEY"))


def _strip_fences(text: str) -> str:
    """Strip markdown code fences from a model response."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    return text.strip()


def parse_ai_findings(raw: str) -> tuple[list[Finding], str | None]:
    """Parse/validate AI output; on failure return ([], warning) instead of raising."""
    try:
        data = json.loads(_strip_fences(raw))
        if not isinstance(data, list):
            return [], "AI returned an unexpected format; no AI findings were used."
        findings: list[Finding] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            item.setdefault("ruleId", "AI001")
            item["source"] = "ai"
            try:
                finding = Finding.model_validate(item)
            except ValidationError:
                continue
            finding.source = "ai"
            finding.confidence = min(finding.confidence, 0.8)
            findings.append(finding)
        return findings, None
    except (json.JSONDecodeError, ValueError):
        return [], "AI response could not be parsed; no AI findings were used."


async def request_ai_review(language: str, redacted_code: str) -> tuple[list[Finding], list[str]]:
    """Call the configured AI provider once. Returns (findings, warnings)."""
    api_key = os.environ.get("AI_API_KEY")
    if not api_key:
        raise AiNotConfiguredError("AI review is not configured")
    base_url = os.environ.get("AI_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
    model = os.environ.get("AI_MODEL", DEFAULT_MODEL)
    prompt = PROMPT_TEMPLATE.format(language=language, code=redacted_code)
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": "You return only JSON arrays of code-review findings."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
    }
    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.post(
            f"{base_url}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload,
        )
        response.raise_for_status()
        body = response.json()
    raw = body["choices"][0]["message"]["content"]
    findings, warning = parse_ai_findings(raw)
    return findings, ([warning] if warning else [])
