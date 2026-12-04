"""API, scoring, diff, redaction, consent and safety tests."""
import os

from fastapi.testclient import TestClient

os.environ.pop("AI_API_KEY", None)
from main import app  # noqa: E402

client = TestClient(app, raise_server_exceptions=False)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_rules_listing_covers_all():
    r = client.get("/rules")
    assert r.status_code == 200
    rule_ids = {x["ruleId"] for x in r.json()}
    assert {"PY001", "PY002", "PY003", "PY004", "PY005", "PY006", "PY007", "PY008", "PY009",
            "C001", "C002", "C003", "C004", "C005"} <= rule_ids
    assert all(x["description"] and x["title"] for x in r.json())


def test_review_sample_and_scoring():
    code = "def get_user_name(users, user_id):\n    count = 0\n    user = users.get(user_id)\n    return user.name.upper()\n"
    r = client.post("/review", json={"language": "python", "sourceCode": code})
    assert r.status_code == 200
    body = r.json()
    # 1 error (15) + 1 warning (5) = 80
    assert body["score"] == 80
    assert body["summary"] == {"errors": 1, "warnings": 1, "info": 0}


def test_review_clean_scores_100():
    r = client.post("/review", json={"language": "python", "sourceCode": "x = 1\nprint(x)\n"})
    assert r.json()["score"] == 100


def test_scoring_floor_and_dismissed_ignored():
    from models import Finding
    from services.scoring import compute_score

    many = [Finding(severity="error", title="t", explanation="e", suggestion="s", ruleId="X") for _ in range(10)]
    assert compute_score(many) == 0
    many[0].status = "dismissed"
    assert compute_score(many) == 0  # still floor, dismissed not double counted
    one = [Finding(severity="info", title="t", explanation="e", suggestion="s", ruleId="X", status="resolved")]
    assert compute_score(one) == 100


def test_enabled_rules_filter():
    r = client.post("/review", json={"language": "python", "sourceCode": "eval('1')\n", "enabledRules": ["PY001"]})
    assert r.json()["findings"] == []


def test_unsupported_language_400():
    r = client.post("/review", json={"language": "rust", "sourceCode": "fn main(){}"})
    assert r.status_code == 400 and "detail" in r.json()


def test_too_long_413():
    r = client.post("/review", json={"language": "python", "sourceCode": "x=1\n" * 6000})
    assert r.status_code == 413


def test_diff_review():
    old = "def f(d):\n    v = d.get('k')\n    return v.x\n"
    new = "def f(d):\n    v = d.get('k')\n    if v is None:\n        return None\n    return v.x\n"
    r = client.post("/review/diff", json={"language": "python", "oldCode": old, "newCode": new})
    body = r.json()
    assert r.status_code == 200
    assert len(body["fixed"]) == 1 and body["introduced"] == []
    assert body["newScore"] > body["oldScore"] and body["summary"]
    # reverse: introduced
    r2 = client.post("/review/diff", json={"language": "python", "oldCode": new, "newCode": old})
    assert len(r2.json()["introduced"]) == 1
    # unchanged
    r3 = client.post("/review/diff", json={"language": "python", "oldCode": old, "newCode": old})
    assert len(r3.json()["unchanged"]) == 1


def test_redact_unit():
    from analyzers.redaction import redact_code

    code = 'password = "hunter2"\napi_key = "sk-abcdefgh12345678"\naws = "AKIAIOSFODNN7EXAMPLE"\nx = 1\n'
    redacted, count = redact_code(code)
    assert "hunter2" not in redacted and "sk-abcdefgh" not in redacted and "AKIA" not in redacted
    assert count >= 3 and "[REDACTED]" in redacted and "x = 1" in redacted


def test_redact_no_false_positive_short_strings():
    from analyzers.redaction import redact_code

    redacted, count = redact_code('name = "hello world"\nprint(name)\n')
    assert count == 0 and "hello world" in redacted


def test_redact_preview_endpoint():
    r = client.post("/redact/preview", json={"sourceCode": 'token = "abc123secret"\n'})
    assert r.status_code == 200
    assert r.json()["redactionCount"] >= 1 and "abc123secret" not in r.json()["redactedCode"]


def test_ai_consent_required_400():
    r = client.post("/review/ai", json={"language": "python", "sourceCode": "x=1", "consent": False})
    assert r.status_code == 400
    r2 = client.post("/review/ai", json={"language": "python", "sourceCode": "x=1"})
    assert r2.status_code == 400


def test_ai_not_configured_503_but_app_works():
    r = client.post("/review/ai", json={"language": "python", "sourceCode": "x=1", "consent": True})
    assert r.status_code == 503 and r.json()["detail"] == "AI review is not configured"
    assert client.get("/health").status_code == 200


def test_ai_parse_failure_returns_empty_not_500():
    from services.ai_review import parse_ai_findings

    findings, warning = parse_ai_findings("not json at all")
    assert findings == [] and warning
    findings2, _ = parse_ai_findings('```json\n[{"line":1,"severity":"info","title":"t","explanation":"e","suggestion":"s","ruleId":"AI001","confidence":0.99}]\n```')
    assert len(findings2) == 1 and findings2[0].source == "ai" and findings2[0].confidence == 0.8


def test_c_review_via_api_and_alias():
    r = client.post("/review", json={"language": "c++", "sourceCode": "void f(){ char b[8]; gets(b); }"})
    assert r.status_code == 200 and any(f["ruleId"] == "C001" for f in r.json()["findings"])
