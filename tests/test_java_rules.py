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
