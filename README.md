# BugBounty — The Code Review Detective (Backend)

A FastAPI backend that reviews small code snippets for beginner programmers.
It returns findings with severity, line number, a beginner-friendly explanation
(English + Bangla), a suggested fix, and a debugging question.
**Findings are suggestions, never proof of a bug.**

## Overview

- **Rule-based review** for Python (AST-based) and C/C++ (pattern-based).
- **Diff review** comparing an old and new revision: fixed / introduced / unchanged.
- **Redaction preview** so users see exactly what would be sent to an AI service.
- **Optional AI review** (provider-agnostic, OpenAI-compatible HTTP API), consent-gated and redacted first.
- **Stateless**: no database. The frontend stores history locally.
- Scoring: `score = 100 - 15*errors - 5*warnings - 1*info`, minimum 0 (open findings only).

## Setup

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
# API at http://127.0.0.1:8000  (interactive docs at /docs)
```

Optional environment variables (see `.env.example`; keys only from environment, never code):

| Variable | Default | Purpose |
|---|---|---|
| `AI_API_KEY` | _(unset)_ | Enables `/review/ai`. Without it that endpoint returns 503 and everything else still works. |
| `AI_MODEL` | `gpt-4o-mini` | Model name sent to the provider. |
| `AI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible base URL; swap to change provider. |
| `CORS_ORIGINS` | `http://localhost:5173,http://localhost:3000` | Comma-separated allowed origins. |

Run tests:

```bash
pytest -q
```

## Endpoints & curl examples

### GET /health
```bash
curl http://127.0.0.1:8000/health
# {"status":"ok","supportedLanguages":["c","cpp","python"]}
```

### GET /rules
Every rule: `ruleId, title, severity, language, description, enabledByDefault`.
```bash
curl http://127.0.0.1:8000/rules
```

### POST /review
```bash
curl -X POST http://127.0.0.1:8000/review -H "Content-Type: application/json" -d '{
  "language": "python",
  "sourceCode": "def get_user_name(users, user_id):\n    count = 0\n    user = users.get(user_id)\n    return user.name.upper()\n"
}'
# Optional: "enabledRules": ["PY001","PY002"] to run only some rules.
```
Returns a `Review`: `id, language, sourceCode, createdAt, findings[], score,
summary {errors,warnings,info}, warnings[]` (warnings lists any rule that failed
and was skipped — a rule can never crash a review).

C/C++ works the same way with `"language": "c"` or `"cpp"` (`"c++"` also accepted).

### POST /review/diff
```bash
curl -X POST http://127.0.0.1:8000/review/diff -H "Content-Type: application/json" -d '{
  "language": "python",
  "oldCode": "def f(d):\n    v = d.get(\"k\")\n    return v.x\n",
  "newCode": "def f(d):\n    v = d.get(\"k\")\n    if v is None:\n        return None\n    return v.x\n"
}'
# -> {"fixed":[...], "introduced":[], "unchanged":[], "summary":"Diff review: 1 fixed.", "oldScore":85, "newScore":100, ...}
```
Findings are matched across revisions by `ruleId` + normalized message.

### POST /redact/preview
```bash
curl -X POST http://127.0.0.1:8000/redact/preview -H "Content-Type: application/json" \
  -d '{"sourceCode": "password = \"hunter2\"\nprint(password)"}'
# -> {"redactedCode":"password = \"[REDACTED]\"\nprint(password)","redactionCount":1}
```

### POST /review/ai
Requires `"consent": true` (otherwise 400). Secrets are redacted before anything
is sent. Returns findings with `source: "ai"` and confidence capped at 0.8.
Without `AI_API_KEY` it returns `503 {"detail":"AI review is not configured"}`.
```bash
curl -X POST http://127.0.0.1:8000/review/ai -H "Content-Type: application/json" -d '{
  "language": "python", "sourceCode": "x = [1,2]\nprint(x[5])", "consent": true
}'
```

### Errors
Consistent shape `{"detail": "message"}`: unsupported language → 400, code over
20,000 characters → 413, missing AI consent → 400, AI not configured → 503.

## Rule list

### Python (`analyzers/python_rules.py`, `analyzers/dataflow.py`)
| ID | Severity | What it checks |
|---|---|---|
| PY001 | warning | Variable assigned in a function but never read (ignores `_names`). |
| PY002 | error | Possible None access: `.get()`, `re.match/search`, `next(..., None)`, or a local function that can return None, used via `.attr`/`[...]` before a guard. Includes evidence trail, confidence, `disproveIf`, `proofInput`. |
| PY003 | warning | Bare `except:` or except block that only does `pass`. |
| PY004 | error | `eval()` / `exec()` in the analyzed code. |
| PY005 | warning | Mutable default argument (`[]`, `{}`, `list()`, …). |
| PY006 | error | Hardcoded secret: password/secret/api_key/token name with a string literal (value never appears in output). |
| PY007 | error | Syntax error — one finding with the real line; other rules stop. |
| PY008 | warning | Unreachable code after `return`/`raise`. |
| PY009 | info | `== None` / `!= None` instead of `is None`. |

### C/C++ (`analyzers/c_rules.py` — comments and string literals are stripped first)
| ID | Severity | What it checks |
|---|---|---|
| C001 | error | `gets()` usage (buffer overflow). |
| C002 | error | `malloc`/`calloc` result dereferenced without a NULL check. |
| C003 | warning | `malloc`/`calloc` without a matching `free` in the same function. |
| C004 | warning | `scanf` argument that looks like a missing `&` (arrays/pointers excluded). |
| C005 | warning | `strcpy`/`sprintf` without bounds checking. |

Adding a language = write an analyzer function `(source, enabledRules) -> (findings, warnings)`
and `register_analyzer("name", fn)` in `registry.py`. Adding a Python/C rule =
decorate a function with `@register_rule(...)` in `analyzers/base.py` style.

## Safety notes

- **User code is never executed.** No `exec`, `eval`, `subprocess`, or importing
  of user code anywhere in this backend. Python code is only `ast.parse()`-d;
  C/C++ code is only pattern-matched on comment/string-stripped text.
- Code longer than **20,000 characters** is rejected with **413**.
- **User source code is never logged.** PY006 findings never include the secret value.
- AI review refuses to run without `"consent": true`, and code is **redacted
  first** (`password/secret/key/token` assignments, `sk-...`, `AKIA...`,
  `Bearer ...`, 32+ char random-looking tokens → `[REDACTED]`).
- API keys come **only from environment variables**.
- `proofInput` values are reasoning examples only — they are never executed.

## Not implemented / simulated

- **AI review is real but provider-dependent**: it makes a live HTTP call only
  when `AI_API_KEY` is set. In tests and by default (no key) it is *not*
  simulated with fake findings — it honestly returns 503. Response parsing is
  defensive: unparseable AI output yields an empty finding list plus a warning,
  never a 500.
- **No database / no history / no auth**: by design; the frontend stores history locally.
- **PY002 is a light, intra-function flow analysis**, not a full type inference
  engine: it does not track values across function calls (other than local
  None-returning functions), aliases through containers, or complex branch joins.
  Findings state this via `confidence` and `disproveIf`.
- **C/C++ analysis is pattern-based**, not a real C parser/compiler: no
  preprocessor, macro expansion, typedef, or cross-function ownership tracking
  (C003 explicitly notes ownership transfer as a way to disprove it).
- Bangla explanations (`explanationBn`) are provided for built-in rules; AI
  findings include them only if the model returns them.
