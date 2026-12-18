# Security frameworks in ScopeGuard

Every finding is mapped to its [OWASP ASVS 5.0](ASVS.md) requirements. Starting from those ids, and from the
finding's CWE, ScopeGuard also places each finding in the other frameworks a security team works with.
`src/scopeguard/frameworks.py` does this. It uses only the standard library and gives the same answer every time.

| Key | Framework | What it tells you about a finding |
|---|---|---|
| `top10_2025` | [OWASP Top 10:2025](https://owasp.org/Top10/2025/) | the risk category (from OWASP's CWE list per category) |
| `wstg` | [OWASP Web Security Testing Guide 4.2](https://owasp.org/www-project-web-security-testing-guide/v42/) | the manual test that confirms it |
| `proactive` | [OWASP Top 10 Proactive Controls 2024](https://top10proactive.owasp.org/) | the control that prevents it |
| `cheat_sheets` | [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) | how to build the fix (linked) |
| `nist_800_53` | [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) | the security control it affects |
| `nist_csf` | [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework) | the CSF category (e.g. PR.PS, PR.DS, PR.AA) |
| `cis` | [CIS Critical Security Controls v8.1](https://www.cisecurity.org/controls) | the CIS control (control level only) |
| `llm_top10` | [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) | AI findings only: LLM01:2025 Prompt Injection |
| `aisvs` | [OWASP AISVS 1.01](https://github.com/OWASP/AISVS) | AI findings only: 2.1.3 (untrusted input to a model) |

Two frameworks do not describe single findings, so they appear only once per scan, as context:

* **OWASP SAMM 2.0** rates how your organisation builds software. A scan supports Verification › Security
  Testing and Requirements-driven Testing (and Implementation › Secure Build when pip-audit checked pinned
  dependencies), but a scan alone never raises a maturity level.
* **OWASP MASVS 2** is for mobile apps, which ScopeGuard does not scan. If your mobile apps use the scanned
  backend, its TLS findings (MASVS-NETWORK) and server-side authentication and authorization findings
  (MASVS-AUTH) apply to them as well. Test the apps themselves with the OWASP MASTG.

## Where you see it

* **Each finding:** `frameworks` in `report.json`, in MCP/A2A `get_scan` and in the console's details pane
  (searchable). In md/html/docx/pdf reports (Excel/CSV: the Frameworks column) it appears as a "Frameworks:" line, and as "How to fix:" links to
  the cheat sheets.
* **Each scan:** every report has a **Security framework crosswalk** section. It lists, per framework, the ids
  that have findings (with the count and the worst severity), followed by the scan-level statements for NIST,
  CIS, SAMM, MASVS, LLM Top 10 / AISVS and WSTG. `report.json` holds the full data under `frameworks`.
  `get_scan.frameworks` has `with_findings` (ids per framework) and `context`.

## Using it

1. **Prioritise by risk category.** Group the findings by Top 10:2025 category so each team can take one
   class of risk at a time.
2. **Confirm by hand.** For each finding, follow its WSTG tests, then use the same tests to cover what an
   automated scan cannot (business logic, session flows).
3. **Fix with the cheat sheet.** The linked cheat sheet shows the secure pattern, and the Proactive Control
   names the practice that keeps the bug from coming back.
4. **Report to compliance.** NIST SP 800-53, NIST CSF and CIS ids show auditors which control a finding
   affects. The scan itself is evidence for NIST RA-5 (and SA-11 when the code was analysed), CSF ID.RA-01
   and CIS Controls 7 and 16. It is not a penetration test (CIS Control 18).
5. **AI-enabled apps.** A page that tries to instruct AI agents is reported as prompt injection (LLM01:2025,
   AISVS 2.1.3). ScopeGuard does **not** test your application's own LLM features (prompts, tools, RAG, how
   model output is handled): review those by hand against the LLM Top 10 and AISVS.

## How the mapping works

* **Top 10:2025:** the finding's CWE is looked up in OWASP's official CWE list per 2025 category. A finding
  without a listed CWE uses its Top 10:2021 category, moved to its 2025 place (for example, SSRF is now part of
  A01 Broken Access Control).
* **WSTG, Proactive Controls, cheat sheets, NIST, CIS:** taken from the finding's ASVS ids through
  `CROSSWALK`. For each framework, the most specific entry wins: requirement (V3.4.1) over section (V3.4)
  over chapter (V3). A finding with no ASVS requirement gets only its Top 10 category.
* **LLM Top 10 / AISVS:** only for prompt-injection findings (CWE-1427, rule `PROMPT_INJECTION`, or
  "prompt injection" in the title).
* A `frameworks` value supplied with a finding is checked: unknown frameworks and unknown ids are dropped.

The whole table is generated into
[SECURITY_CHECKS.md](SECURITY_CHECKS.md#security-framework-crosswalk-srcscopeguardframeworkspy).

## Changing the mapping

Edit `CROSSWALK` (by ASVS id, section or chapter) or the id tables in `src/scopeguard/frameworks.py`, run
`uv run python scripts/gen_checks_doc.py`, then `uv run pytest tests/test_frameworks.py`. The tests check that
every id exists in its framework table, that every `CROSSWALK` key is a real ASVS chapter, section or
requirement, and that every mapped ASVS requirement reaches Proactive Controls, a cheat sheet, NIST CSF and CIS.
A new cheat sheet must be a page that exists (`<name>_Cheat_Sheet.html`).

## Data and licenses

Only ids, short names and links are used, and the mapping is ScopeGuard's own. The sources are the OWASP Top 10
2025 docs, the WSTG v4.2 checklist, Proactive Controls 2024, LLM Top 10 2025 and AISVS 1.01 (OWASP Foundation,
CC BY-SA 4.0), NIST SP 800-53 Rev. 5 and CSF 2.0 (U.S. government works, public domain), and CIS Controls v8.1
(control numbers and titles only; © Center for Internet Security, CC BY-NC-ND 4.0). See
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
