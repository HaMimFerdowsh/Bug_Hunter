"""Language -> analyzer registry. Add a language by registering an analyzer."""
from __future__ import annotations

from typing import Callable

from analyzers.base import RULE_REGISTRY
from models import Finding, RuleInfo

# analyzer signature: (source_code, enabled_rules) -> (findings, warnings)
AnalyzerFunc = Callable[[str, "list[str] | None"], "tuple[list[Finding], list[str]]"]

_ANALYZERS: dict[str, AnalyzerFunc] = {}
_ALIASES: dict[str, str] = {"py": "python", "c++": "cpp", "cplusplus": "cpp", "cc": "cpp", "cxx": "cpp"}


def register_analyzer(language: str, func: AnalyzerFunc) -> None:
    """Register an analyzer for a language name."""
    _ANALYZERS[language.lower()] = func


def normalize_language(language: str) -> str:
    """Normalize a language name/alias to its canonical key."""
    key = language.strip().lower()
    return _ALIASES.get(key, key)


def get_analyzer(language: str) -> AnalyzerFunc | None:
    """Return the analyzer for a language, or None if unsupported."""
    return _ANALYZERS.get(normalize_language(language))


def supported_languages() -> list[str]:
    """Return canonical supported language names."""
    return sorted(_ANALYZERS)


def all_rules() -> list[RuleInfo]:
    """Return public info for every registered rule."""
    # Importing analyzers populates RULE_REGISTRY (done in _bootstrap).
    return [
        RuleInfo(
            ruleId=m.ruleId,
            title=m.title,
            severity=m.severity,  # type: ignore[arg-type]
            language=m.language,
            description=m.description,
            enabledByDefault=m.enabledByDefault,
        )
        for m in sorted(RULE_REGISTRY, key=lambda r: (r.ruleId, r.language))
    ]


def _bootstrap() -> None:
    """Import analyzer modules and wire them into the registry."""
    from analyzers.c_rules import analyze_c
    from analyzers.python_rules import analyze_python

    register_analyzer("python", analyze_python)
    register_analyzer("c", analyze_c)
    register_analyzer("cpp", lambda s, e: analyze_c(s, e, language="cpp"))


_bootstrap()
