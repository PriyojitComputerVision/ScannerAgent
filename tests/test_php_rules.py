"""PHP source rules in the code SAST (scopeguard.codecheck BACKEND_RULES, PHP_EXT)."""
from __future__ import annotations

import pytest

from scopeguard import asvs, codecheck

_RULES = {r[0]: r for r in codecheck.BACKEND_RULES}
PHP_RULE_IDS = [rid for rid, r in _RULES.items() if r[7] == codecheck.PHP_EXT]


def _hits(code: str) -> set[str]:
    view = "\n".join(codecheck.php_code_view(code))
    return {rid for rid in PHP_RULE_IDS if _RULES[rid][1].search(view)}


def test_there_are_ten_php_rules_each_with_a_recommendation_cwe_and_asvs():
    assert len(PHP_RULE_IDS) == 10
    for rid in PHP_RULE_IDS:
        r = _RULES[rid]
        assert r[6] and r[5].startswith("CWE-")
        assert codecheck.RECOMMENDATIONS[rid] == r[6]
        assert rid in asvs.RULES


@pytest.mark.parametrize("rid, code", [
    ("PHP_EVAL", "function calc($expr) { return eval('return ' . $expr . ';'); }"),
    ("PHP_COMMAND_EXEC", 'function ping($host) { return shell_exec("ping -c 1 " . $host); }'),
    ("PHP_COMMAND_EXEC", "function lookup($name) { return `nslookup $name`; }"),
    ("PHP_SQL_CONCAT", 'mysqli_query($db, "SELECT * FROM users WHERE id = $id");'),
    ("PHP_SQL_CONCAT", "$pdo->query('SELECT * FROM users WHERE name = ' . $name);"),
    ("PHP_UNSERIALIZE", "$cart = unserialize($cookieValue);"),
    ("PHP_FILE_INCLUDE", "include 'pages/' . $_GET['page'] . '.php';"),
    ("PHP_EXTRACT_INPUT", "extract($_POST);"),
    ("PHP_WEAK_PASSWORD_HASH", "$stored = md5($password);"),
    ("PHP_TLS_VERIFY_OFF", "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);"),
    ("PHP_TLS_VERIFY_OFF", "$ctx = stream_context_create(['ssl' => ['verify_peer' => false]]);"),
    ("PHP_XXE_NOENT", "$doc->loadXML($xml, LIBXML_NOENT);"),
    ("PHP_DISPLAY_ERRORS", "ini_set('display_errors', '1');"),
])
def test_php_rule_fires(rid, code):
    assert rid in _hits(code), f"{rid} did not match"


@pytest.mark.parametrize("code", [
    'function ping($host) { return shell_exec("ping -c 1 " . escapeshellarg($host)); }',
    "exec('ls -l', $output);",
    "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([$id]);",
    "$cart = unserialize($cookieValue, ['allowed_classes' => false]);",
    "$hash = password_hash($password, PASSWORD_DEFAULT);",
    "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);",
    "$doc->loadXML($xml);",
    "ini_set('display_errors', '0');",
    "include __DIR__ . '/config.php';",
])
def test_safe_php_code_has_no_php_findings(code):
    assert not _hits(code)


@pytest.mark.parametrize("code", [
    "// $stored = md5($password);",
    "# $cart = unserialize($cookieValue);",
    "/* curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); */",
])
def test_comments_are_not_findings(code):
    assert not _hits(code)


def test_php_code_view_keeps_attributes_and_line_lengths():
    code = "#[Route('/x')]\n// md5($password)\n$a = 1; # note\n"
    lines = codecheck.php_code_view(code)
    assert lines[0] == "#[Route('/x')]"
    assert "md5" not in lines[1] and "note" not in lines[2] and "$a = 1;" in lines[2]
    assert [len(x) for x in lines] == [len(x) for x in code.split("\n")]


def test_php_is_a_known_code_extension():
    assert ".php" in codecheck.PHP_EXT
    assert ".php" in codecheck.CODE_EXT and ".php" in codecheck.TEXT_EXT
