"""Java (JVM) source rules in the code SAST (scopeguard.codecheck BACKEND_RULES, JAVA_EXT)."""
from __future__ import annotations

import pytest

from scopeguard import codecheck

_RULES = {r[0]: r for r in codecheck.BACKEND_RULES}
JAVA_RULE_IDS = [rid for rid, r in _RULES.items() if r[7] == codecheck.JAVA_EXT]


def _hits(code: str) -> set[str]:
    return {rid for rid, r in _RULES.items()
            if r[7] in (None, codecheck.JAVA_EXT) and r[1] is not None and r[1].search(code)}


def test_every_java_rule_has_a_recommendation_and_cwe():
    for rid in JAVA_RULE_IDS:
        r = _RULES[rid]
        assert r[6] and r[5].startswith("CWE-")
        assert codecheck.RECOMMENDATIONS[rid] == r[6]


@pytest.mark.parametrize("rid, code", [
    ("JAVA_RUNTIME_EXEC", 'Runtime.getRuntime().exec("ping " + request.getParameter("h"));'),
    ("JAVA_DESERIALIZE", "ObjectInputStream in = new ObjectInputStream(s); Object o = in.readObject();"),
    ("JAVA_SQL_CONCAT", 'stmt.executeQuery("SELECT * FROM u WHERE n=\'" + name + "\'");'),
    ("JAVA_XXE", "DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();"),
    ("JAVA_WEAK_HASH", 'MessageDigest md = MessageDigest.getInstance("MD5");'),
    ("JAVA_TRUST_ALL_CERTS", "public void checkServerTrusted(X509Certificate[] c, String a) {}"),
    ("JAVA_PRINT_STACK_TRACE", "} catch (Exception e) { e.printStackTrace(); }"),
])
def test_java_rule_fires(rid, code):
    assert rid in _hits(code), f"{rid} did not match"


@pytest.mark.parametrize("code", [
    "int total = a + b;",
    'PreparedStatement ps = conn.prepareStatement("SELECT * FROM u WHERE n = ?");',
    'MessageDigest md = MessageDigest.getInstance("SHA-256");',
    "logger.error(\"failed\", e);",
])
def test_safe_java_code_has_no_java_findings(code):
    assert not (_hits(code) & set(JAVA_RULE_IDS))


def test_java_is_a_known_code_extension():
    assert ".java" in codecheck.CODE_EXT and ".java" in codecheck.TEXT_EXT


SAFE_JAVA = {
    "SafeXml.java": (
        "class SafeXml { Object f() throws Exception {\n"
        "  DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n"
        '  dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n'
        "  return dbf; } }\n"),
    "SafeDeser.java": (
        "class SafeDeser { Object r(InputStream s) throws Exception {\n"
        "  ObjectInputStream in = new ObjectInputStream(s);\n"
        '  in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.Dto;!*"));\n'
        "  return in.readObject(); } }\n"),
    "Comments.java": (
        "class C { void run() {\n"
        "  // old code: e.printStackTrace();\n"
        '  /* Runtime.getRuntime().exec("rm " + path); removed */\n'
        "} }\n"),
}


def _java_findings(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    res = codecheck.Results()
    codecheck.scan_source(res, str(tmp_path))
    return [f for f in res.findings if f["title"].startswith("JAVA_")], res.verification


def test_mitigated_and_commented_java_is_not_reported(tmp_path):
    found, verification = _java_findings(tmp_path, SAFE_JAVA)
    assert found == []
    assert verification["reasons"].get("mitigated", 0) == 3  # XXE + 2 deserialization lines
    assert verification["reasons"].get("string", 0) == 2     # the two commented-out lines


def test_unmitigated_java_is_still_reported(tmp_path):
    found, _ = _java_findings(tmp_path, {"U.java": (
        "class U { void a(InputStream s) throws Exception {\n"
        "  Object o = new ObjectInputStream(s).readObject();\n"
        "  DocumentBuilderFactory d = DocumentBuilderFactory.newInstance();\n"
        "  try { x(); } catch (Exception e) { e.printStackTrace(); } } }\n")})
    assert {f["title"].split(":")[0] for f in found} == {"JAVA_DESERIALIZE", "JAVA_XXE", "JAVA_PRINT_STACK_TRACE"}


def test_java_comment_view_keeps_lines_and_strings():
    view = codecheck.java_code_view('a(); // x\n"//not a comment"; /* b\nc */ d();')
    assert len(view) == 3 and view[0].startswith("a();") and "x" not in view[0]
    assert '"//not a comment"' in view[1] and "b" not in view[1]
    assert view[2].rstrip().endswith("d();") and "c" not in view[2]
