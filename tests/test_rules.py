"""At least two cases per rule (triggers / does not trigger), plus the required sample."""
from analyzers.c_rules import analyze_c
from analyzers.python_rules import analyze_python


def ids(findings):
    return [f.ruleId for f in findings]


# ---- Required sample -------------------------------------------------------
SAMPLE = '''def get_user_name(users, user_id):
    count = 0
    user = users.get(user_id)
    return user.name.upper()
'''


def test_required_sample():
    findings, warnings = analyze_python(SAMPLE)
    assert warnings == []
    py001 = [f for f in findings if f.ruleId == "PY001"]
    assert len(py001) == 1 and py001[0].severity == "warning" and py001[0].line == 2
    assert "count" in py001[0].title
    py002 = [f for f in findings if f.ruleId == "PY002"]
    assert len(py002) == 1 and py002[0].severity == "error" and py002[0].line == 4
    assert py002[0].evidence and py002[0].evidence[0].line == 3 and py002[0].evidence[-1].line == 4
    assert 0.0 < py002[0].confidence <= 1.0
    assert py002[0].proofInput
    assert all(f.explanationBn for f in findings)


# ---- PY001
def test_py001_triggers():
    f, _ = analyze_python("def f():\n    x = 1\n    return 2\n")
    assert "PY001" in ids(f)


def test_py001_no_trigger_used_and_underscore():
    f, _ = analyze_python("def f():\n    _tmp = 1\n    y = 2\n    return y\n")
    assert "PY001" not in ids(f)


# ---- PY002
def test_py002_dict_get():
    f, _ = analyze_python("def f(d):\n    v = d.get('k')\n    return v.x\n")
    hits = [x for x in f if x.ruleId == "PY002"]
    assert hits and hits[0].disproveIf and hits[0].debugQuestion


def test_py002_direct_re_match_chain_high_confidence():
    f, _ = analyze_python("import re\ndef f(t):\n    return re.match(r'\\d+', t).group()\n")
    hits = [x for x in f if x.ruleId == "PY002"]
    assert hits and hits[0].confidence >= 0.9


def test_py002_no_trigger_guarded_if():
    f, _ = analyze_python("def f(d):\n    v = d.get('k')\n    if v is not None:\n        return v.x\n    return None\n")
    assert "PY002" not in ids(f)


def test_py002_no_trigger_early_return():
    f, _ = analyze_python("def f(d):\n    v = d.get('k')\n    if v is None:\n        return None\n    return v.x\n")
    assert "PY002" not in ids(f)


def test_py002_no_trigger_plain_value():
    f, _ = analyze_python("def f(d):\n    v = d['k']\n    return v.x\n")
    assert "PY002" not in ids(f)


def test_py002_local_none_function_and_next():
    code = "def find(xs):\n    for x in xs:\n        if x:\n            return x\n    return None\ndef f(xs):\n    v = find(xs)\n    return v[0]\n"
    f, _ = analyze_python(code)
    assert "PY002" in ids(f)
    f2, _ = analyze_python("def f(xs):\n    v = next((x for x in xs if x), None)\n    return v.x\n")
    assert "PY002" in ids(f2)


# ---- PY003
def test_py003_bare_and_empty():
    assert "PY003" in ids(analyze_python("try:\n    x = 1\nexcept:\n    pass\n")[0])
    assert "PY003" in ids(analyze_python("try:\n    x = 1\nexcept ValueError:\n    pass\n")[0])


def test_py003_no_trigger():
    f, _ = analyze_python("try:\n    x = 1\nexcept ValueError as e:\n    print(e)\n")
    assert "PY003" not in ids(f)


# ---- PY004
def test_py004_triggers():
    assert "PY004" in ids(analyze_python("eval('1+1')\n")[0])
    assert "PY004" in ids(analyze_python("exec('x=1')\n")[0])


def test_py004_no_trigger():
    assert "PY004" not in ids(analyze_python("import ast\nast.literal_eval('1')\n")[0])


# ---- PY005
def test_py005_triggers():
    assert "PY005" in ids(analyze_python("def f(items=[]):\n    return items\n")[0])
    assert "PY005" in ids(analyze_python("def f(opts={}):\n    return opts\n")[0])


def test_py005_no_trigger():
    assert "PY005" not in ids(analyze_python("def f(items=None):\n    return items or []\n")[0])


# ---- PY006
def test_py006_triggers_and_value_not_leaked():
    f, _ = analyze_python('api_key = "supersecret123"\nprint(api_key)\n')
    hits = [x for x in f if x.ruleId == "PY006"]
    assert hits and "supersecret123" not in hits[0].explanation


def test_py006_no_trigger():
    assert "PY006" not in ids(analyze_python('password = ""\nname = "bob"\n')[0])


# ---- PY007
def test_py007_syntax_error_line_and_stops():
    f, _ = analyze_python("def f(:\n    pass\n")
    assert len(f) == 1 and f[0].ruleId == "PY007" and f[0].severity == "error" and f[0].line == 1


def test_py007_no_trigger_valid_code():
    assert "PY007" not in ids(analyze_python("x = 1\n")[0])


# ---- PY008
def test_py008_triggers():
    f, _ = analyze_python("def f():\n    return 1\n    print('never')\n")
    assert "PY008" in ids(f)


def test_py008_no_trigger():
    assert "PY008" not in ids(analyze_python("def f():\n    print('hi')\n    return 1\n")[0])


# ---- PY009
def test_py009_triggers():
    assert "PY009" in ids(analyze_python("def f(x):\n    return x == None\n")[0])


def test_py009_no_trigger():
    assert "PY009" not in ids(analyze_python("def f(x):\n    return x is None\n")[0])


# ---- C001
def test_c001_triggers():
    assert "C001" in ids(analyze_c("void f(){ char b[10]; gets(b); }")[0])


def test_c001_no_trigger_in_comment_or_string():
    assert "C001" not in ids(analyze_c('void f(){ /* gets(b); */ char *s = "gets(x)"; }')[0])
    assert "C001" not in ids(analyze_c("void f(){ char b[10]; fgets(b, sizeof b, stdin); }")[0])


# ---- C002
def test_c002_triggers():
    code = "void f(){ int *p = (int*)malloc(sizeof(int)); *p = 5; free(p); }"
    assert "C002" in ids(analyze_c(code)[0])


def test_c002_no_trigger_checked():
    code = "void f(){ int *p = malloc(sizeof(int)); if (p == NULL) { return; } *p = 5; free(p); }"
    assert "C002" not in ids(analyze_c(code)[0])


def test_c002_no_trigger_unused():
    code = "void f(){ int *p = malloc(sizeof(int)); free(p); }"
    assert "C002" not in ids(analyze_c(code)[0])


# ---- C003
def test_c003_triggers():
    assert "C003" in ids(analyze_c("void f(){ int *p = malloc(4); if (!p) return; *p = 1; }")[0])


def test_c003_no_trigger_freed():
    assert "C003" not in ids(analyze_c("void f(){ int *p = malloc(4); if (!p) return; *p = 1; free(p); }")[0])


# ---- C004
def test_c004_triggers():
    code = 'void f(){ int n; scanf("%d", n); }'
    assert "C004" in ids(analyze_c(code)[0])


def test_c004_no_trigger_ampersand_and_array():
    assert "C004" not in ids(analyze_c('void f(){ int n; scanf("%d", &n); }')[0])
    assert "C004" not in ids(analyze_c('void f(){ char b[20]; scanf("%s", b); }')[0])


# ---- C005
def test_c005_triggers():
    assert "C005" in ids(analyze_c("void f(char*s){ char b[10]; strcpy(b, s); }")[0])
    assert "C005" in ids(analyze_c("void f(char*s){ char b[10]; sprintf(b, s); }")[0])


def test_c005_no_trigger():
    assert "C005" not in ids(analyze_c('void f(char*s){ char b[10]; snprintf(b, sizeof b, "%s", s); }')[0])
