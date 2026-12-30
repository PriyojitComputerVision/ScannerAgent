"""Local semgrep rules for JavaScript / TypeScript, Java and PHP (src/pentest_agent/semgrep/javascript.yml,
java.yml, php.yml):
every rule fires on its vulnerable line, the safe idioms (comments, strings, parameterised queries, sanitizers,
arrow-function timers) never fire, and the code SAST step runs only the rule files of the languages present.
The samples are written to a temp folder (never kept as .js / .java / .php files in the repo, which a self-scan would
report). The real semgrep run is skipped when semgrep is not installed (CI)."""
from __future__ import annotations

import json
import os
import subprocess

import pytest

from pentest_agent import code_tools
from scopeguard.limits import RunResult

SAMPLE_COMPONENT_TSX = 'import DOMPurify from "dompurify";\n\nexport function Bad({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n\nexport function Good({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n}\n'
SAMPLE_SAFE_JAVA = 'import java.security.MessageDigest;\nimport java.sql.*;\nimport javax.crypto.Cipher;\nimport javax.servlet.http.*;\n\npublic class Safe {\n    // Runtime.getRuntime().exec("ping " + host);   (commented out)\n    void run(HttpServletRequest req, HttpServletResponse resp, Connection conn) throws Exception {\n        String doc = "never call st.executeQuery(\\"... \\" + x)";\n        new ProcessBuilder("ping", "-c", "1", "example.org").start();\n        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");\n        ps.setString(1, req.getParameter("name"));\n        ps.executeQuery();\n        MessageDigest.getInstance("SHA-256");\n        Cipher.getInstance("AES/GCM/NoPadding");\n        resp.sendRedirect("/home");\n        resp.getWriter().write(org.owasp.encoder.Encode.forHtml(req.getParameter("q")));\n        Cookie c = new Cookie("sid", "x");\n        c.setSecure(true);\n        c.setHttpOnly(true);\n        System.out.println(doc);\n    }\n}\n'
SAMPLE_SAFE_JS = '// Safe idioms that mention the same APIs: none of these may be reported.\n// eval(userCode); cp.exec("ls " + dir);  (commented out)\nconst cp = require("child_process");\nconst crypto = require("crypto");\n\nfunction handler(req, res, db, el) {\n  const note = "never call eval(x) or el.innerHTML = x";\n  setTimeout(() => refresh(), 10);\n  setTimeout(refresh, 10);\n  cp.exec("ls -la");\n  setTimeout(function () { refresh(); }, 10);\n  cp.execFile("git", ["log", req.query.ref]);\n  db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);\n  db.query("SELECT 1");\n  el.innerHTML = "<b>static</b>";\n  el.textContent = req.query.msg;\n  el.innerHTML = DOMPurify.sanitize(req.query.msg);\n  crypto.createHash("sha256").update(req.body.pw);\n  res.redirect("/home");\n  res.sendFile("index.html", { root: __dirname });\n  return note;\n}\n'
SAMPLE_VULNERABLE_JAVA = 'import java.io.*;\nimport java.nio.file.*;\nimport java.security.MessageDigest;\nimport java.sql.*;\nimport javax.crypto.Cipher;\nimport javax.net.ssl.*;\nimport javax.servlet.http.*;\n\npublic class Vulnerable {\n    void run(HttpServletRequest req, HttpServletResponse resp, Connection conn, Statement st) throws Exception {\n        Runtime.getRuntime().exec("ping " + req.getParameter("host"));\n        new ProcessBuilder("sh", "-c", req.getParameter("cmd")).start();\n        st.executeQuery("SELECT * FROM users WHERE name = \'" + req.getParameter("name") + "\'");\n        conn.prepareStatement(String.format("DELETE FROM t WHERE id = %s", req.getParameter("id")));\n        MessageDigest.getInstance("MD5");\n        Cipher.getInstance("DES/CBC/PKCS5Padding");\n        Cipher.getInstance("AES/ECB/PKCS5Padding");\n        HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);\n        resp.sendRedirect(req.getParameter("next"));\n        new File(req.getParameter("path"));\n        Paths.get(req.getParameter("file"));\n        resp.getWriter().write(req.getParameter("q"));\n        Cookie c = new Cookie("sid", "x");\n        c.setSecure(false);\n        c.setHttpOnly(false);\n    }\n\n    void config(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {\n        http.csrf().disable();\n    }\n}\n'
SAMPLE_VULNERABLE_JS = 'const cp = require("child_process");\nconst fs = require("fs");\nconst crypto = require("crypto");\nconst jwt = require("jsonwebtoken");\n\nfunction handler(req, res, db, el, userCode) {\n  eval(userCode);\n  setTimeout("run(" + userCode + ")", 10);\n  cp.exec("ls " + req.query.dir);\n  cp.execSync(`git log ${req.query.ref}`);\n  db.query("SELECT * FROM users WHERE id = " + req.params.id);\n  db.query(`DELETE FROM t WHERE name = \'${req.body.name}\'`);\n  el.innerHTML = req.query.msg;\n  document.write(location.hash);\n  const agent = { rejectUnauthorized: false };\n  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n  crypto.createHash("md5").update(req.body.pw);\n  res.redirect(req.query.next);\n  res.sendFile(req.params.file);\n  fs.readFileSync(req.query.path);\n  jwt.verify(req.headers.token, key, { algorithms: ["HS256", "none"] });\n}\n'
SAMPLE_VULNERABLE_PHP = '<?php\nfunction handler($db, $pdo) {\n    system("ping " . $_GET["host"]);\n    $out = shell_exec($_POST["cmd"]);\n    mysqli_query($db, "SELECT * FROM u WHERE id = " . $_GET["id"]);\n    $pdo->query("DELETE FROM t WHERE n = \'" . $_REQUEST["n"] . "\'");\n    $o = unserialize($_COOKIE["state"]);\n    include $_GET["page"];\n    echo $_GET["q"];\n    eval($code);\n    $h = md5($password);\n    $ch = curl_init();\n    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n}\n'
SAMPLE_SAFE_PHP = '<?php\n// system("ping " . $_GET["host"]);  (commented out)\n# eval($code);\nfunction handler($db, $pdo) {\n    $note = "never echo $_GET directly";\n    system("ping -c 1 " . escapeshellarg($_GET["host"]));\n    $st = $pdo->prepare("SELECT * FROM u WHERE id = ?");\n    $st->execute([$_GET["id"]]);\n    $o = json_decode($_COOKIE["state"], true);\n    include "header.php";\n    echo htmlspecialchars($_GET["q"], ENT_QUOTES);\n    $h = password_hash($password, PASSWORD_DEFAULT);\n    $sum = md5($fileContents);\n    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);\n    return $note;\n}\n'
SAMPLES = {"vulnerable.js": SAMPLE_VULNERABLE_JS, "safe.js": SAMPLE_SAFE_JS, "Component.tsx": SAMPLE_COMPONENT_TSX,
           "Vulnerable.java": SAMPLE_VULNERABLE_JAVA, "Safe.java": SAMPLE_SAFE_JAVA,
           "vulnerable.php": SAMPLE_VULNERABLE_PHP, "safe.php": SAMPLE_SAFE_PHP}
EXPECTED = {
    "vulnerable.js": set(range(7, 22)),                       # every line of the handler body
    "Vulnerable.java": {*range(11, 23), 24, 25, 29},
    "Component.tsx": {4},                                     # not the DOMPurify line
    "vulnerable.php": {*range(3, 12), 13},                 # every vulnerable line, not curl_init
    "safe.js": set(), "Safe.java": set(), "safe.php": set(),
}


def test_rule_files_name_known_categories_and_cwes():
    for lang, path in code_tools.SEMGREP_RULE_FILES.items():
        text = path.read_text(encoding="utf-8")
        cats = {ln.split('category: "', 1)[1].split('"', 1)[0] for ln in text.splitlines() if 'category: "' in ln}
        assert cats and cats <= code_tools._KNOWN_CATEGORIES, lang
        assert text.count("  - id: ") == text.count('cwe: "CWE-'), lang


@pytest.mark.skipif(code_tools.semgrep_binary() is None, reason="semgrep not installed")
def test_rules_fire_on_vulnerable_lines_only(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    for name, text in SAMPLES.items():
        (src / name).write_text(text, encoding="utf-8")
    cmd = [code_tools.semgrep_binary(), "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
           "--no-git-ignore", *(a for lang in ("javascript", "java", "php")
                                for a in ("--config", str(code_tools.SEMGREP_RULE_FILES[lang]))), "src"]
    out = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True, timeout=300,
                         env={**os.environ, "SEMGREP_SEND_METRICS": "off"}, check=False)
    data = json.loads(out.stdout)
    assert not data.get("errors")
    hits: dict[str, set[int]] = {name: set() for name in SAMPLES}
    for r in data["results"]:
        hits[r["path"].replace("\\", "/").rsplit("/", 1)[-1]].add(r["start"]["line"])
    assert hits == EXPECTED


def test_the_step_runs_only_the_rule_files_of_present_languages(monkeypatch, tmp_path):
    seen = {}

    def fake_run(cmd, **_kw):
        seen["cmd"] = cmd
        return RunResult(0, json.dumps({"results": [], "version": "1.0"}), "")

    monkeypatch.setattr(code_tools, "semgrep_binary", lambda: "semgrep")
    monkeypatch.setattr(code_tools, "run_limited", fake_run)
    ws = code_tools.Workspace(work=tmp_path, src=tmp_path / "src", py_files=0, dependencies={}, js_files=2)
    run = code_tools.run_semgrep(ws)
    configs = [seen["cmd"][i + 1] for i, a in enumerate(seen["cmd"]) if a == "--config"]
    assert [os.path.basename(c) for c in configs] == ["javascript.yml"] and run.status == "ok"
    assert "javascript.yml" in run.detail
    ws = code_tools.Workspace(work=tmp_path, src=tmp_path / "src", py_files=0, dependencies={}, php_files=1)
    code_tools.run_semgrep(ws)
    configs = [seen["cmd"][i + 1] for i, a in enumerate(seen["cmd"]) if a == "--config"]
    assert [os.path.basename(c) for c in configs] == ["php.yml"]
    ws = code_tools.Workspace(work=tmp_path, src=tmp_path / "src", py_files=0, dependencies={})
    assert code_tools.run_semgrep(ws).status == "skipped"


def test_semgrep_not_installed_note_names_every_language():
    assert "JavaScript / TypeScript, Java and PHP" in code_tools.NOT_RUN_EFFECT["semgrep"]


def test_minified_bundles_are_left_out(tmp_path):
    """Library code inside a built bundle (React DOM's own innerHTML) is not the project's finding."""
    bundle = tmp_path / "report.js"
    bundle.write_text("var a=1;" * 300 + "e.innerHTML=n;\n", encoding="utf-8")
    source = tmp_path / "view.js"
    source.write_text("el.innerHTML = msg;\n", encoding="utf-8")
    assert code_tools.is_minified(bundle) and not code_tools.is_minified(source)
    assert not code_tools.is_minified(tmp_path / "Main.java")
