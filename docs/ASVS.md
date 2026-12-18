# OWASP ASVS 5.0 in ScopeGuard

The [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/)
(ASVS) is a list of what a secure web application must do. ScopeGuard maps every finding to the ASVS
requirements it fails, and every report shows how much of ASVS the scan covered. This guide explains
how to read that and how to use it to harden an application.

## ASVS in one minute

* **Requirements** have ids like `V3.4.3`: chapter 3 (Web Frontend Security), section 4 (Browser
  Security Mechanism Headers), requirement 3 (send a Content-Security-Policy).
* **17 chapters**, 345 requirements in version 5.0.0: encoding and sanitization, validation, web frontend,
  API, files, authentication, sessions, authorization, tokens, OAuth/OIDC, cryptography, communication,
  configuration, data protection, secure coding, logging and errors, WebRTC.
* **Three levels.** Level 1 (70 requirements) is the minimum for every application. Level 2 (+183) is the
  target for most applications that handle sensitive data. Level 3 (+92) is for critical systems. Each level
  includes everything below it, so an L2 application must meet L1 and L2.

ScopeGuard uses **ASVS 5.0.0** (May 2025). Requirement numbers changed completely from 4.0.3, so ids in
older documents will not match.

## Where you see it

| Place | What it shows |
|---|---|
| Every finding (report, `report.json`, console, MCP/A2A `get_scan`) | `asvs`: the requirement ids it fails, e.g. `["V3.4.3"]`, shown as `V3.4.3 (L2)` |
| Report section **OWASP ASVS 5.0.0 coverage** (md, html, docx, pdf; Excel/CSV: the ASVS column of each finding) | per level: requirements in ASVS, checked by this scan, with findings; then one row per checked requirement |
| `report.json` → `asvs` | the full coverage data (below) |
| MCP / A2A `get_scan` → `asvs` | a summary: per-level counts, ids with findings, how many were checked and not checked |
| Console finding card | an `ASVS V…` pill, and an **OWASP ASVS 5.0** row in the details; the search box finds ids |
| [SECURITY_CHECKS.md](SECURITY_CHECKS.md#owasp-asvs-500-mapping-srcscopeguardasvspy) | the whole mapping: every rule, website check and CWE, with its requirements |

## Using it, step by step

1. **Choose your target level.** L1 for anything public, L2 if you handle accounts, personal data or
   payments, L3 for high-value or regulated systems.
2. **Scan with both layers and an active profile.** Scope *website + code* covers the most requirements:
   the website checks see headers, cookies, TLS and exposed files, and the source-code SAST step sees
   injection, crypto, secrets and authorization code. Use the `standard` profile or higher: `quick` sends
   no test payloads, so injection requirements (V1.2.x, V5.3.2, V3.7.2, ...) are not checked and the report
   does not count them. OS command injection (V1.2.5) and the upload requirements (V5.2.1, V5.2.2, V5.3.1)
   are tested on the website only by `aggressive` / `auth_deep` (admin), and by the code rules when you
   add source code.

   ```bash
   uv run pentest-agent      # console: New scan, scope "Website + code", profile standard
   ```

   In an MCP client: `start_scan(target_url=..., git_url=..., scan_scope="website_and_code",
   profile="standard", authorization_confirmed=true)`.
3. **Read the coverage table first.** Rows with findings come first, worst severity shown. Start with
   L1 rows: they are the minimum.
4. **Triage and fix per requirement, not per finding.** One requirement often explains several findings.
   For example, six missing headers on twenty pages are a handful of V3.4.x requirements, usually one
   middleware change. Each finding's recommendation, and for code findings the per-rule *How to fix*
   section, says what to change.
5. **Re-scan.** Fixed requirements move from *findings* to *checked, nothing found*.
6. **Review the rest by hand.** The report says how many requirements were *not checked automatically*
   (usually about 300 of 345). These include documentation, business logic, password policy, MFA,
   session lifetime and logging. Take the ASVS chapters for your level as a checklist for them. A
   scanner cannot verify them.

## Reading the coverage

```json
"asvs": {
  "standard": "OWASP ASVS", "version": "5.0.0", "layers": ["website"], "profile": "standard",
  "levels": [{"level": 1, "total": 70, "checked": 17, "with_findings": 8}, ...],
  "requirements": [
    {"id": "V3.4.3", "level": 2, "chapter": "V3 Web Frontend Security",
     "summary": "A Content-Security-Policy restricts scripts and other resources",
     "status": "findings", "findings": 2, "worst": "high"},
    {"id": "V3.4.4", "level": 2, "...": "...", "status": "checked", "findings": 0, "worst": null}
  ],
  "not_checked": 299, "mapped_findings": 31, "unmapped_findings": 2, "note": "..."
}
```

* **`findings`**: at least one finding maps to the requirement. Findings are leads: triage them,
  some can be false positives.
* **`checked`**: the scan ran a check for this requirement and found nothing. **This is not a pass.**
  The check covers the pages and code it saw, with the patterns it knows.
* **Not listed** (`not_checked`): the scan has no automated check for the requirement, or the layer that
  has one did not run (no source code, `quick` profile).
* **`unmapped_findings`**: findings with no ASVS requirement, for example a missing
  `Permissions-Policy` header (ASVS 5.0 has no requirement for it), PEP 8 style, container settings or
  `security.txt`. They are still real findings: ASVS just does not cover them.
* **`layers`**: `website` unless the scope was code only; `code` when the source-code step analysed code.

An automated scan never "passes" ASVS at any level, and the report says so.

## How a finding is mapped

`src/scopeguard/asvs.py` (stdlib, deterministic, no LLM) tries three things in order:

1. **Rule id.** Titles like `JS_EVAL: ...` or `SQL_STRING_BUILD: ...` (the website JavaScript rules and the
   source-code rules) use `RULES`. Rules that ASVS does not cover are listed in `UNMAPPED_RULES` (and every
   `STYLE_*` rule), so "no requirement" is always a decision.
2. **Title** (website checks). Many website findings share a generic CWE, for example every missing
   header is CWE-693, so `TITLE_RULES` matches the title (`Content-Security-Policy` → V3.4.3,
   `X-Content-Type-Options` → V3.4.4). The first match wins. Each pattern names the lowest profile
   that runs its check: *standard+* checks (test payloads) are not counted on `quick`, and
   *aggressive / auth_deep* checks (time-based command injection, upload tests) only on those profiles.
   HSTS (V3.4.1) is counted only for `https://` targets, the only ones the engine checks it on.
3. **CWE** (code tools: bandit, semgrep, CodeQL, and anything else). `CWE` maps CWE numbers to
   requirements. Tool findings never use title matching, because their free-text titles could match
   by accident.

A finding can map to more than one requirement (an exposed `.env` file fails both V13.3.1, secrets
management, and V13.4.7, files served). Findings that arrive with their own valid `asvs` ids keep them,
and unknown ids are dropped.

## Adding or changing a check

* **A new rule** (`codecheck`, `engine.JS_RULES`): add it to `asvs.RULES`, or to `asvs.UNMAPPED_RULES`
  when no ASVS requirement fits. `tests/test_asvs.py` fails until you do.
* **A new website check:** make sure its title matches the right `TITLE_RULES` pattern, or add one
  (and mark it active if it only runs on `standard`+).
* **A new requirement id** needs a summary in `asvs.SUMMARIES` (our own short wording). The test checks
  that every id exists in ASVS 5.0.0 and has a summary.
* Then regenerate the catalogue: `uv run python scripts/gen_checks_doc.py`.

## Other frameworks

The same ASVS ids place each finding in OWASP Top 10:2025, WSTG, Proactive Controls, the Cheat Sheet Series,
NIST SP 800-53 / CSF 2.0, CIS Controls and (AI findings) the LLM Top 10 and AISVS: see [FRAMEWORKS.md](FRAMEWORKS.md).

## Data and license

Requirement ids and levels come from the official ASVS 5.0.0 release
(`5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json` in
[github.com/OWASP/ASVS](https://github.com/OWASP/ASVS), commit `55c2dab`). ScopeGuard ships only the
ids and levels. The one-line summaries are our own wording, not the standard's text. Read the full
requirement in the standard before you sign off a fix. ASVS is © OWASP Foundation, licensed
CC BY-SA 4.0.

The CWE mapping is curated in `asvs.py`. The ASVS project's own CWE export (`v5.0.be_cwe_mapping.json`)
was left incomplete during the 5.0 renumbering; for example it maps CWE-79 (XSS) only to DOM clobbering.
