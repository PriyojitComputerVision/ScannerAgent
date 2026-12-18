"""Security framework crosswalk for findings (stdlib only, deterministic).

Each finding already carries its OWASP ASVS 5.0.0 requirement ids (:mod:`scopeguard.asvs`). This module
maps a finding onto the other frameworks a security team works with:

==================  ===========================================================================
``top10_2025``      OWASP Top 10:2025 category, from the CWE lists OWASP publishes per category
                    (fallback: the finding's Top 10:2021 category, moved to its 2025 place)
``wstg``            OWASP Web Security Testing Guide v4.2 test ids: how to verify the issue by hand
``proactive``       OWASP Top 10 Proactive Controls 2024: the control that prevents it
``cheat_sheets``    OWASP Cheat Sheet Series: implementation details for the fix
``nist_800_53``     NIST SP 800-53 Rev. 5 controls
``nist_csf``        NIST Cybersecurity Framework 2.0 categories
``cis``             CIS Critical Security Controls v8.1 (control level)
``llm_top10``       OWASP Top 10 for LLM Applications 2025 (AI-specific findings only)
``aisvs``           OWASP AI Security Verification Standard 1.01 (AI-specific findings only)
==================  ===========================================================================

The ASVS-based columns come from :data:`CROSSWALK`, keyed by ASVS requirement, section or chapter (the most
specific entry wins per framework). OWASP SAMM and MASVS do not describe single findings (SAMM rates an
organisation's practices, MASVS mobile apps): :func:`crosswalk` adds scan-level context for them instead.

All ids, names and links were taken from the official sources (OWASP Top 10 2025 docs, WSTG v4.2
checklist, Proactive Controls 2024, LLM Top 10 2025, AISVS 1.01, NIST SP 800-53 Rev. 5, NIST CSF 2.0, CIS
Controls v8.1); the mapping itself is ScopeGuard's own. Guide: docs/FRAMEWORKS.md.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from scopeguard import asvs

# --------------------------------------------------------------------------- the frameworks
FRAMEWORKS: dict[str, dict[str, str]] = {
    "top10_2025": {"name": "OWASP Top 10", "version": "2025", "url": "https://owasp.org/Top10/2025/"},
    "wstg": {"name": "OWASP Web Security Testing Guide", "version": "4.2",
             "url": "https://owasp.org/www-project-web-security-testing-guide/v42/"},
    "proactive": {"name": "OWASP Top 10 Proactive Controls", "version": "2024",
                  "url": "https://top10proactive.owasp.org/"},
    "cheat_sheets": {"name": "OWASP Cheat Sheet Series", "version": "", "url": "https://cheatsheetseries.owasp.org/"},
    "nist_800_53": {"name": "NIST SP 800-53", "version": "Rev. 5",
                    "url": "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
    "nist_csf": {"name": "NIST Cybersecurity Framework", "version": "2.0", "url": "https://www.nist.gov/cyberframework"},
    "cis": {"name": "CIS Critical Security Controls", "version": "v8.1", "url": "https://www.cisecurity.org/controls"},
    "llm_top10": {"name": "OWASP Top 10 for LLM Applications", "version": "2025", "url": "https://genai.owasp.org/llm-top-10/"},
    "aisvs": {"name": "OWASP AI Security Verification Standard (AISVS)", "version": "1.01",
              "url": "https://github.com/OWASP/AISVS"},
}
KEYS = tuple(FRAMEWORKS)

TOP10_2025 = {
    "A01": "Broken Access Control", "A02": "Security Misconfiguration", "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures", "A05": "Injection", "A06": "Insecure Design", "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures", "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
# The CWEs OWASP lists under each Top 10:2025 category (github.com/OWASP/Top10, 2025/docs/en/A0x_2025-*.md).
_TOP10_2025_CWES = {
    "A01": "22 23 36 59 61 65 200 201 219 276 281 282 283 284 285 352 359 377 379 402 424 425 441 497 538 540 548 "
           "552 566 601 615 639 668 732 749 862 863 918 922 1275",
    "A02": "5 11 13 15 16 260 315 489 526 547 611 614 776 942 1004 1174",
    "A03": "447 477 1035 1104 1329 1357 1395",
    "A04": "261 296 319 320 321 322 323 324 325 326 327 328 329 330 331 332 334 335 336 337 338 340 342 347 523 757 "
           "759 760 780 916 1240 1241",
    "A05": "20 74 76 77 78 79 80 83 86 88 89 90 91 93 94 95 96 97 98 99 103 104 112 113 114 115 116 129 159 470 493 "
           "500 564 610 643 644 917",
    "A06": "73 183 256 266 269 286 311 312 313 316 362 382 419 434 436 444 451 454 472 501 522 525 539 598 602 628 "
           "642 646 653 656 657 676 693 799 807 841 1021 1022 1125",
    "A07": "258 259 287 288 289 290 291 293 294 295 297 298 299 300 302 303 304 305 306 307 308 309 346 350 384 521 "
           "613 620 640 798 940 941 1390 1391 1392 1393",
    "A08": "345 353 426 427 494 502 506 509 565 784 829 830 915 926",
    "A09": "117 221 223 532 778",
    "A10": "209 215 234 235 248 252 274 280 369 390 391 394 396 397 460 476 478 484 550 636 703 754 755 756",
}
TOP10_2025_BY_CWE = {int(n): cat for cat, nums in _TOP10_2025_CWES.items() for n in nums.split()}
# Top 10:2021 category -> its 2025 place (SSRF moved into Broken Access Control, XSS was already Injection).
TOP10_2021_TO_2025 = {
    "A01:2021": "A01", "A02:2021": "A04", "A03:2021": "A05", "A04:2021": "A06", "A05:2021": "A02", "A06:2021": "A03",
    "A07:2021": "A07", "A08:2021": "A08", "A09:2021": "A09", "A10:2021": "A01", "Cross-Site Scripting": "A05",
}

WSTG = {  # WSTG v4.2 test ids used below (checklist/checklist.json of the v4.2 tag)
    "WSTG-INFO-02": "Fingerprint Web Server", "WSTG-INFO-04": "Enumerate Applications on Webserver",
    "WSTG-INFO-05": "Review Webpage Content for Information Leakage",
    "WSTG-CONF-02": "Test Application Platform Configuration",
    "WSTG-CONF-03": "Test File Extensions Handling for Sensitive Information",
    "WSTG-CONF-04": "Review Old Backup and Unreferenced Files for Sensitive Information",
    "WSTG-CONF-05": "Enumerate Infrastructure and Application Admin Interfaces", "WSTG-CONF-06": "Test HTTP Methods",
    "WSTG-CONF-07": "Test HTTP Strict Transport Security", "WSTG-CONF-08": "Test RIA Cross Domain Policy",
    "WSTG-IDNT-04": "Testing for Account Enumeration and Guessable User Account",
    "WSTG-ATHN-01": "Testing for Credentials Transported over an Encrypted Channel",
    "WSTG-ATHN-03": "Testing for Weak Lock Out Mechanism", "WSTG-ATHN-06": "Testing for Browser Cache Weaknesses",
    "WSTG-ATHZ-01": "Testing Directory Traversal File Include", "WSTG-ATHZ-02": "Testing for Bypassing Authorization Schema",
    "WSTG-ATHZ-03": "Testing for Privilege Escalation", "WSTG-ATHZ-04": "Testing for Insecure Direct Object References",
    "WSTG-SESS-02": "Testing for Cookies Attributes", "WSTG-SESS-05": "Testing for Cross Site Request Forgery",
    "WSTG-INPV-01": "Testing for Reflected Cross Site Scripting", "WSTG-INPV-02": "Testing for Stored Cross Site Scripting",
    "WSTG-INPV-05": "Testing for SQL Injection", "WSTG-INPV-06": "Testing for LDAP Injection",
    "WSTG-INPV-07": "Testing for XML Injection", "WSTG-INPV-09": "Testing for XPath Injection",
    "WSTG-INPV-11": "Testing for Code Injection", "WSTG-INPV-12": "Testing for Command Injection",
    "WSTG-INPV-15": "Testing for HTTP Splitting Smuggling", "WSTG-INPV-17": "Testing for Host Header Injection",
    "WSTG-INPV-18": "Testing for Server-side Template Injection", "WSTG-INPV-19": "Testing for Server-Side Request Forgery",
    "WSTG-ERRH-01": "Testing for Improper Error Handling", "WSTG-ERRH-02": "Testing for Stack Traces",
    "WSTG-CRYP-01": "Testing for Weak Transport Layer Security",
    "WSTG-CRYP-03": "Testing for Sensitive Information Sent via Unencrypted Channels",
    "WSTG-CRYP-04": "Testing for Weak Encryption", "WSTG-BUSL-08": "Test Upload of Unexpected File Types",
    "WSTG-BUSL-09": "Test Upload of Malicious Files", "WSTG-CLNT-01": "Testing for DOM-Based Cross Site Scripting",
    "WSTG-CLNT-02": "Testing for JavaScript Execution", "WSTG-CLNT-03": "Testing for HTML Injection",
    "WSTG-CLNT-04": "Testing for Client-side URL Redirect", "WSTG-CLNT-07": "Testing Cross Origin Resource Sharing",
    "WSTG-CLNT-08": "Testing for Cross Site Flashing", "WSTG-CLNT-09": "Testing for Clickjacking",
    "WSTG-CLNT-11": "Testing Web Messaging", "WSTG-CLNT-12": "Testing Browser Storage", "WSTG-APIT-01": "Testing GraphQL",
}
PROACTIVE = {
    "C1": "Implement Access Control", "C2": "Use Cryptography to Protect Data",
    "C3": "Validate all Input & Handle Exceptions", "C4": "Address Security from the Start",
    "C5": "Secure By Default Configurations", "C6": "Keep your Components Secure", "C7": "Secure Digital Identities",
    "C8": "Leverage Browser Security Features", "C9": "Implement Security Logging and Monitoring",
    "C10": "Stop Server Side Request Forgery",
}
CHEAT_SHEET_BASE = "https://cheatsheetseries.owasp.org/cheatsheets/"
CHEAT_SHEETS = {  # page name (…/<name>_Cheat_Sheet.html, each checked to exist) -> title
    "Cross_Site_Scripting_Prevention": "Cross Site Scripting Prevention",
    "DOM_based_XSS_Prevention": "DOM based XSS Prevention", "SQL_Injection_Prevention": "SQL Injection Prevention",
    "OS_Command_Injection_Defense": "OS Command Injection Defense", "LDAP_Injection_Prevention": "LDAP Injection Prevention",
    "Injection_Prevention": "Injection Prevention", "Input_Validation": "Input Validation",
    "Server_Side_Request_Forgery_Prevention": "Server Side Request Forgery Prevention",
    "XML_External_Entity_Prevention": "XML External Entity Prevention", "Deserialization": "Deserialization",
    "HTTP_Headers": "HTTP Security Response Headers", "Content_Security_Policy": "Content Security Policy",
    "HTTP_Strict_Transport_Security": "HTTP Strict Transport Security", "Clickjacking_Defense": "Clickjacking Defense",
    "Cross-Site_Request_Forgery_Prevention": "Cross-Site Request Forgery Prevention",
    "Session_Management": "Session Management", "HTML5_Security": "HTML5 Security",
    "Third_Party_Javascript_Management": "Third Party JavaScript Management",
    "Unvalidated_Redirects_and_Forwards": "Unvalidated Redirects and Forwards", "File_Upload": "File Upload",
    "Authentication": "Authentication", "Authorization": "Authorization",
    "Insecure_Direct_Object_Reference_Prevention": "Insecure Direct Object Reference Prevention",
    "JSON_Web_Token_for_Java": "JSON Web Token",  # nosec B105 - cheat sheet title, not a credential
    "Cryptographic_Storage": "Cryptographic Storage",
    "Password_Storage": "Password Storage",  # nosec B105 - cheat sheet title, not a credential
    "Transport_Layer_Security": "Transport Layer Security",
    "Secrets_Management": "Secrets Management", "Error_Handling": "Error Handling", "Logging": "Logging",
    "Vulnerable_Dependency_Management": "Vulnerable Dependency Management",
    "Software_Supply_Chain_Security": "Software Supply Chain Security", "Mass_Assignment": "Mass Assignment",
    "Prototype_Pollution_Prevention": "Prototype Pollution Prevention", "Denial_of_Service": "Denial of Service",
    "GraphQL": "GraphQL", "REST_Security": "REST Security",
    "LLM_Prompt_Injection_Prevention": "LLM Prompt Injection Prevention",
}
NIST_800_53 = {
    "AC-3": "Access Enforcement", "AC-4": "Information Flow Enforcement", "AC-6": "Least Privilege",
    "AC-7": "Unsuccessful Logon Attempts", "AU-3": "Content of Audit Records", "CM-6": "Configuration Settings",
    "CM-7": "Least Functionality", "IA-5": "Authenticator Management", "IA-6": "Authentication Feedback",
    "RA-5": "Vulnerability Monitoring and Scanning", "SA-11": "Developer Testing and Evaluation",
    "SC-5": "Denial-of-Service Protection", "SC-7": "Boundary Protection",
    "SC-8": "Transmission Confidentiality and Integrity", "SC-12": "Cryptographic Key Establishment and Management",
    "SC-13": "Cryptographic Protection", "SC-17": "Public Key Infrastructure Certificates",
    "SC-23": "Session Authenticity", "SC-28": "Protection of Information at Rest", "SI-2": "Flaw Remediation",
    "SI-7": "Software, Firmware, and Information Integrity", "SI-10": "Information Input Validation",
    "SI-11": "Error Handling", "SI-17": "Fail-safe Procedures", "SR-3": "Supply Chain Controls and Processes",
}
NIST_CSF = {
    "ID.RA": "Risk Assessment", "PR.AA": "Identity Management, Authentication, and Access Control",
    "PR.DS": "Data Security", "PR.PS": "Platform Security",
}
CIS = {
    "2": "Inventory and Control of Software Assets", "3": "Data Protection",
    "4": "Secure Configuration of Enterprise Assets and Software", "5": "Account Management",
    "6": "Access Control Management", "7": "Continuous Vulnerability Management", "8": "Audit Log Management",
    "16": "Application Software Security", "18": "Penetration Testing",
}
LLM_TOP10 = {
    "LLM01:2025": "Prompt Injection", "LLM02:2025": "Sensitive Information Disclosure", "LLM03:2025": "Supply Chain",
    "LLM04:2025": "Data and Model Poisoning", "LLM05:2025": "Improper Output Handling", "LLM06:2025": "Excessive Agency",
    "LLM07:2025": "System Prompt Leakage", "LLM08:2025": "Vector and Embedding Weaknesses",
    "LLM09:2025": "Misinformation", "LLM10:2025": "Unbounded Consumption",
}
AISVS_CHAPTERS = {
    "C1": "Training Data Integrity and Traceability", "C2": "Input Validation", "C3": "Model Lifecycle Management",
    "C4": "Infrastructure", "C5": "Access Control and Identity", "C6": "Supply Chain", "C7": "Model Behavior",
    "C8": "Memory, Embeddings and Vector Database", "C9": "Orchestration and Agentic Action", "C10": "MCP Security",
    "C11": "Adversarial Robustness", "C12": "Monitoring and Logging",
}
AISVS = {"2.1.3": "C2 Input Validation: inputs that could steer the model are treated as untrusted and screened "
                  "for prompt injection"}

NAMES: dict[str, dict[str, str]] = {
    "top10_2025": {f"{k}:2025": v for k, v in TOP10_2025.items()}, "wstg": WSTG, "proactive": PROACTIVE,
    "cheat_sheets": CHEAT_SHEETS, "nist_800_53": NIST_800_53, "nist_csf": NIST_CSF, "cis": CIS,
    "llm_top10": LLM_TOP10, "aisvs": AISVS,
}

# --------------------------------------------------------------------------- ASVS -> the other frameworks
_Row = dict[str, tuple[str, ...]]
_PS, _DS, _AA = ("PR.PS",), ("PR.DS",), ("PR.AA",)
CROSSWALK: dict[str, _Row] = {
    # chapters (defaults)
    "V1": {"proactive": ("C3",), "nist_800_53": ("SI-10",), "nist_csf": _PS, "cis": ("16",),
           "cheat_sheets": ("Injection_Prevention",)},
    "V3": {"proactive": ("C8",), "nist_800_53": ("CM-6",), "nist_csf": _PS, "cis": ("16",),
           "cheat_sheets": ("HTML5_Security",)},
    "V4": {"proactive": ("C5",), "nist_800_53": ("CM-7",), "nist_csf": _PS, "cis": ("16",),
           "cheat_sheets": ("REST_Security",)},
    "V5": {"proactive": ("C3",), "nist_800_53": ("SI-10",), "nist_csf": _PS, "cis": ("16",),
           "cheat_sheets": ("File_Upload",), "wstg": ("WSTG-BUSL-08", "WSTG-BUSL-09")},
    "V6": {"proactive": ("C7",), "nist_800_53": ("IA-5",), "nist_csf": _AA, "cis": ("5", "16"),
           "cheat_sheets": ("Authentication",)},
    "V8": {"proactive": ("C1",), "nist_800_53": ("AC-3", "AC-6"), "nist_csf": _AA, "cis": ("6", "16"),
           "cheat_sheets": ("Authorization",), "wstg": ("WSTG-ATHZ-02", "WSTG-ATHZ-03")},
    "V9": {"proactive": ("C7",), "nist_800_53": ("SC-23",), "nist_csf": _AA, "cis": ("16",),
           "cheat_sheets": ("JSON_Web_Token_for_Java",)},
    "V11": {"proactive": ("C2",), "nist_800_53": ("SC-13",), "nist_csf": _DS, "cis": ("3", "16"),
            "cheat_sheets": ("Cryptographic_Storage",), "wstg": ("WSTG-CRYP-04",)},
    "V12": {"proactive": ("C2",), "nist_800_53": ("SC-8",), "nist_csf": _DS, "cis": ("3", "16"),
            "cheat_sheets": ("Transport_Layer_Security",), "wstg": ("WSTG-CRYP-01",)},
    "V13": {"proactive": ("C5",), "nist_800_53": ("CM-6", "CM-7"), "nist_csf": _PS, "cis": ("4", "16"),
            "cheat_sheets": ("Error_Handling",)},
    "V14": {"proactive": ("C2",), "nist_800_53": ("SC-28",), "nist_csf": _DS, "cis": ("3", "16"),
            "cheat_sheets": ("HTML5_Security",)},
    "V15": {"proactive": ("C4",), "nist_800_53": ("SI-10",), "nist_csf": _PS, "cis": ("16",),
            "cheat_sheets": ("Input_Validation",)},
    "V16": {"proactive": ("C9",), "nist_800_53": ("AU-3",), "nist_csf": _PS, "cis": ("8", "16"),
            "cheat_sheets": ("Logging",)},
    # requirements (override their chapter per framework)
    "V1.2.1": {"wstg": ("WSTG-INPV-01", "WSTG-INPV-02", "WSTG-INPV-15"),
               "cheat_sheets": ("Cross_Site_Scripting_Prevention",)},
    "V1.2.2": {"wstg": ("WSTG-CLNT-01",), "cheat_sheets": ("Cross_Site_Scripting_Prevention",)},
    "V1.2.4": {"wstg": ("WSTG-INPV-05",), "cheat_sheets": ("SQL_Injection_Prevention",)},
    "V1.2.5": {"wstg": ("WSTG-INPV-12",), "cheat_sheets": ("OS_Command_Injection_Defense",)},
    "V1.2.6": {"wstg": ("WSTG-INPV-06",), "cheat_sheets": ("LDAP_Injection_Prevention",)},
    "V1.2.7": {"wstg": ("WSTG-INPV-09",)},
    "V1.3.2": {"wstg": ("WSTG-INPV-11", "WSTG-CLNT-02")},
    "V1.3.6": {"wstg": ("WSTG-INPV-19",), "proactive": ("C10",), "nist_800_53": ("SC-7", "SI-10"),
               "cheat_sheets": ("Server_Side_Request_Forgery_Prevention",)},
    "V1.3.7": {"wstg": ("WSTG-INPV-18",)},
    "V1.3.12": {"nist_800_53": ("SI-10", "SC-5"), "cheat_sheets": ("Denial_of_Service",)},
    "V1.5.1": {"wstg": ("WSTG-INPV-07",), "cheat_sheets": ("XML_External_Entity_Prevention",)},
    "V1.5.2": {"cheat_sheets": ("Deserialization",)},
    "V3.2.2": {"wstg": ("WSTG-CLNT-01", "WSTG-CLNT-03"), "nist_800_53": ("SI-10",),
               "cheat_sheets": ("DOM_based_XSS_Prevention",)},
    "V3.3": {"wstg": ("WSTG-SESS-02",), "proactive": ("C7", "C8"), "nist_800_53": ("SC-23", "SC-8"),
             "cheat_sheets": ("Session_Management",)},
    "V3.4": {"cheat_sheets": ("HTTP_Headers",)},
    "V3.5": {"cheat_sheets": ("HTTP_Headers",)},
    "V3.4.1": {"wstg": ("WSTG-CONF-07",), "nist_800_53": ("SC-8",), "cheat_sheets": ("HTTP_Strict_Transport_Security",)},
    "V3.4.2": {"wstg": ("WSTG-CLNT-07",), "nist_800_53": ("AC-4",), "cheat_sheets": ("HTTP_Headers",)},
    "V3.4.3": {"cheat_sheets": ("Content_Security_Policy",)},
    "V3.4.6": {"wstg": ("WSTG-CLNT-09",), "cheat_sheets": ("Clickjacking_Defense",)},
    "V3.5.1": {"wstg": ("WSTG-SESS-05",), "nist_800_53": ("SC-23",),
               "cheat_sheets": ("Cross-Site_Request_Forgery_Prevention",)},
    "V3.5.2": {"wstg": ("WSTG-CLNT-07",), "nist_800_53": ("AC-4",), "cheat_sheets": ("HTTP_Headers",)},
    "V3.5.5": {"wstg": ("WSTG-CLNT-11",), "nist_800_53": ("AC-4",)},
    "V3.6.1": {"proactive": ("C6", "C8"), "nist_800_53": ("SI-7",), "cheat_sheets": ("Third_Party_Javascript_Management",)},
    "V3.7.1": {"wstg": ("WSTG-CONF-08", "WSTG-CLNT-08")},
    "V3.7.2": {"wstg": ("WSTG-CLNT-04",), "nist_800_53": ("SI-10",),
               "cheat_sheets": ("Unvalidated_Redirects_and_Forwards",)},
    "V4.1.3": {"wstg": ("WSTG-INPV-17",), "proactive": ("C3",), "nist_800_53": ("SI-10",)},
    "V4.1.4": {"wstg": ("WSTG-CONF-06",)},
    "V4.3.2": {"wstg": ("WSTG-APIT-01",), "cheat_sheets": ("GraphQL",)},
    "V5.2.1": {"nist_800_53": ("SI-10", "SC-5")},
    "V5.3.2": {"wstg": ("WSTG-ATHZ-01",), "nist_800_53": ("AC-3", "SI-10"), "cheat_sheets": ("Input_Validation",)},
    "V5.3.3": {"wstg": ("WSTG-ATHZ-01",), "nist_800_53": ("AC-3", "SI-10")},
    "V6.3.1": {"wstg": ("WSTG-ATHN-03",), "nist_800_53": ("AC-7",)},
    "V6.3.8": {"wstg": ("WSTG-IDNT-04",), "nist_800_53": ("IA-6",)},
    "V8.2.2": {"wstg": ("WSTG-ATHZ-04",), "cheat_sheets": ("Insecure_Direct_Object_Reference_Prevention",)},
    "V11.4.2": {"nist_800_53": ("IA-5", "SC-13"), "cheat_sheets": ("Password_Storage",)},
    "V12.2.1": {"wstg": ("WSTG-CRYP-03", "WSTG-ATHN-01")},
    "V12.3.2": {"nist_800_53": ("SC-8", "SC-17")},
    "V13.3.1": {"proactive": ("C2",), "nist_800_53": ("SC-12", "IA-5"), "nist_csf": _DS, "cis": ("3", "16"),
                "cheat_sheets": ("Secrets_Management",), "wstg": ("WSTG-INFO-05",)},
    "V13.4.1": {"wstg": ("WSTG-CONF-04", "WSTG-INFO-05")},
    "V13.4.2": {"wstg": ("WSTG-CONF-02", "WSTG-ERRH-01")},
    "V13.4.3": {"wstg": ("WSTG-CONF-02",)},
    "V13.4.4": {"wstg": ("WSTG-CONF-06",)},
    "V13.4.5": {"wstg": ("WSTG-CONF-05", "WSTG-INFO-04")},
    "V13.4.6": {"wstg": ("WSTG-INFO-02",)},
    "V13.4.7": {"wstg": ("WSTG-CONF-03", "WSTG-CONF-04")},
    "V14.3.2": {"wstg": ("WSTG-ATHN-06",), "nist_800_53": ("SC-28",)},
    "V14.3.3": {"wstg": ("WSTG-CLNT-12",), "proactive": ("C8",), "cheat_sheets": ("HTML5_Security",)},
    "V15.2.1": {"proactive": ("C6",), "nist_800_53": ("SI-2", "RA-5"), "cis": ("2", "7", "16"),
                "cheat_sheets": ("Vulnerable_Dependency_Management",)},
    "V15.2.2": {"nist_800_53": ("SC-5",), "cheat_sheets": ("Denial_of_Service",)},
    "V15.2.3": {"proactive": ("C5",), "nist_800_53": ("CM-7",), "wstg": ("WSTG-CONF-05",)},
    "V15.2.4": {"proactive": ("C6",), "nist_800_53": ("SR-3", "SI-7"), "cis": ("2", "16"),
                "cheat_sheets": ("Software_Supply_Chain_Security",)},
    "V15.3.3": {"proactive": ("C3",), "nist_800_53": ("AC-3", "SI-10"), "cheat_sheets": ("Mass_Assignment",)},
    "V15.3.6": {"proactive": ("C3",), "cheat_sheets": ("Prototype_Pollution_Prevention",)},
    "V15.4.2": {"nist_800_53": ()},
    "V16.5": {"proactive": ("C3",), "nist_800_53": ("SI-11",), "cheat_sheets": ("Error_Handling",),
              "wstg": ("WSTG-ERRH-01", "WSTG-ERRH-02")},
    "V16.5.2": {"nist_800_53": ("SI-17",), "wstg": ()},
}
_ASVS_KEYS = ("wstg", "proactive", "cheat_sheets", "nist_800_53", "nist_csf", "cis")


def _row_for(rid: str) -> _Row:
    """Per framework, the most specific CROSSWALK entry of an ASVS id (requirement > section > chapter)."""
    parts = rid.split(".")
    out: _Row = {}
    for key in (".".join(parts[:i]) for i in range(len(parts), 0, -1)):
        for fw, ids in CROSSWALK.get(key, {}).items():
            out.setdefault(fw, ids)
    return out


def _get(f: Any, key: str) -> Any:
    if isinstance(f, Mapping):
        return f.get(key)
    value = getattr(f, key, None)
    return getattr(value, "value", value)


def _top10_2025(f: Any) -> list[str]:
    cat = TOP10_2025_BY_CWE.get(asvs.cwe_number(_get(f, "cwe")) or -1)
    if cat is None:
        old = str(_get(f, "category") or "")
        cat = next((v for k, v in TOP10_2021_TO_2025.items() if old.startswith(k)), None)
    return [f"{cat}:2025"] if cat else []


def is_ai_finding(f: Any) -> bool:
    """Text written to hijack an AI agent (engine and codecheck PROMPT_INJECTION checks, CWE-1427)."""
    return (asvs.cwe_number(_get(f, "cwe")) == 1427 or asvs.rule_id(_get(f, "title")) == "PROMPT_INJECTION"
            or "prompt injection" in str(_get(f, "title") or "").lower())


def _ordered(fw: str, ids: Iterable[str]) -> list[str]:
    order = {k: i for i, k in enumerate(NAMES[fw])}
    return sorted(set(ids), key=lambda x: (order.get(x, 10_000), x))


def for_finding(f: Any) -> dict[str, list[str]]:
    """The finding's ids per framework (only frameworks with at least one id)."""
    out: dict[str, set[str]] = {fw: set() for fw in KEYS}
    out["top10_2025"].update(_top10_2025(f))
    for rid in asvs.ids_of(f):
        for fw, ids in _row_for(rid).items():
            out[fw].update(ids)
    if is_ai_finding(f):
        out["llm_top10"].add("LLM01:2025")
        out["aisvs"].add("2.1.3")
        out["cheat_sheets"].add("LLM_Prompt_Injection_Prevention")
        out["proactive"].add("C3")
        out["nist_800_53"].add("SI-10")
        out["nist_csf"].add("PR.PS")
        out["cis"].add("16")
    return {fw: _ordered(fw, ids) for fw, ids in out.items() if ids}


def ids_of(f: Any) -> dict[str, list[str]]:
    """Stored ``frameworks`` of a finding when it has them, else :func:`for_finding`."""
    stored = _get(f, "frameworks")
    if isinstance(stored, Mapping) and stored:
        return {fw: [str(x) for x in v if str(x) in NAMES[fw]] for fw, v in stored.items()
                if fw in NAMES and isinstance(v, (list, tuple))}
    return for_finding(f)


def cheat_sheet_url(name: str) -> str | None:
    return CHEAT_SHEET_BASE + name + "_Cheat_Sheet.html" if name in CHEAT_SHEETS else None


def label(fw: str, item: str) -> str:
    """``"A02:2025 Security Misconfiguration"``, ``"WSTG-CONF-07 Test HTTP Strict Transport Security"``."""
    name = NAMES.get(fw, {}).get(item, "")
    if fw == "cheat_sheets":
        return f"{name} Cheat Sheet" if name else item
    if fw == "cis":
        return f"Control {item}: {name}"
    if fw == "aisvs":
        return f"{item} ({name})"
    return f"{item} {name}".strip()


SHORT = {"top10_2025": "Top 10:2025", "wstg": "WSTG", "proactive": "Proactive Controls", "cheat_sheets": "Cheat sheets",
         "nist_800_53": "NIST 800-53", "nist_csf": "NIST CSF", "cis": "CIS v8.1", "llm_top10": "LLM Top 10",
         "aisvs": "AISVS"}


def compact(f: Any) -> list[tuple[str, str]]:
    """``[("Top 10:2025", "A02"), ("WSTG", "WSTG-CONF-07"), ...]`` for one finding (cheat sheets by title)."""
    rows = []
    for fw, ids in ids_of(f).items():
        if fw == "cheat_sheets":
            text = ", ".join(CHEAT_SHEETS.get(i, i) for i in ids)
        elif fw == "cis":
            text = ", ".join(f"Control {i}" for i in ids)
        elif fw == "top10_2025":
            text = ", ".join(f"{i} {NAMES[fw].get(i, '')}".strip() for i in ids)
        else:
            text = ", ".join(ids)
        rows.append((SHORT[fw], text))
    return rows


def compact_text(f: Any) -> str:
    return " · ".join(f"{k}: {v}" for k, v in compact(f)) or "n/a"


# --------------------------------------------------------------------------- one scan
_SEV = ("critical", "high", "medium", "low", "info")


def _worst(a: str | None, b: str) -> str:
    rank = {s: i for i, s in enumerate(_SEV)}
    return b if a is None or rank.get(b, 9) < rank.get(a, 9) else a


def context(layers: Iterable[str], items: Mapping[str, list]) -> list[dict[str, str]]:
    """Scan-level statements: how this scan relates to frameworks that do not describe single findings."""
    layers = set(layers)
    out = [
        {"framework": "NIST CSF 2.0", "text": ("ID.RA-01 (vulnerabilities in assets are identified, validated and "
                                               "recorded): this scan is such an identification step.")},
        {"framework": "NIST SP 800-53 Rev. 5", "text": ("RA-5 (Vulnerability Monitoring and Scanning)"
                                                         + (" and SA-11 (Developer Testing and Evaluation, static "
                                                            "analysis of the source code)" if "code" in layers else "")
                                                         + ": the scan is evidence for these controls; repeat it on "
                                                         "a schedule and after changes.")},
        {"framework": "CIS Controls v8.1", "text": ("Control 7 (Continuous Vulnerability Management) and Control 16 "
                                                    "(Application Software Security): run scans regularly and fix by "
                                                    "risk. An automated scan is not a penetration test (Control 18).")},
        {"framework": "OWASP SAMM 2.0", "text": ("Supports Verification > Security Testing (stream A, scalable "
                                                 "baseline: automated testing) and Requirements-driven Testing "
                                                 "(control verification against ASVS)"
                                                 + ("; pip-audit supports Implementation > Secure Build (stream B, "
                                                    "software dependencies)" if "code" in layers else "")
                                                 + ". SAMM rates your organisation's practices: a scan alone does not "
                                                 "raise a maturity level.")},
        {"framework": "OWASP MASVS 2", "text": ("Mobile apps are not scanned. If mobile apps use this backend, its "
                                                "TLS findings (MASVS-NETWORK) and server-side authentication and "
                                                "authorization findings (MASVS-AUTH) apply to them too; test the apps "
                                                "themselves with the OWASP MASTG.")},
        {"framework": "OWASP LLM Top 10 2025 / AISVS 1.01",
         "text": (("Prompt-injection text was found (LLM01:2025, AISVS 2.1.3): if this application feeds page or user "
                   "content to an LLM, that content must be treated as untrusted. ") if items.get("llm_top10") else "")
         + ("The scan checks pages for text that tries to instruct AI agents. It does not test an application's own "
            "LLM features (prompts, tools, RAG, model output handling): review those against the LLM Top 10 and "
            "AISVS by hand.")},
        {"framework": "OWASP WSTG 4.2", "text": ("The WSTG ids next to each finding are the manual test procedures to "
                                                 "confirm it and to cover what an automated scan cannot.")},
    ]
    return out


def crosswalk(findings: Iterable[Any], layers: Iterable[str] = ("website",)) -> dict:
    """Per framework, the ids with findings (count, worst severity), plus scan-level context."""
    layers = list(layers)
    hits: dict[str, dict[str, dict]] = {fw: {} for fw in KEYS}
    for f in findings:
        sev = str(_get(f, "severity") or "info").lower()
        for fw, ids in ids_of(f).items():
            for i in ids:
                h = hits[fw].setdefault(i, {"findings": 0, "worst": None})
                h["findings"] += 1
                h["worst"] = _worst(h["worst"], sev)
    items = {fw: [{"id": i, "name": label(fw, i), "findings": found[i]["findings"], "worst": found[i]["worst"],
                   **({"url": cheat_sheet_url(i)} if fw == "cheat_sheets" else {})}
                  for i in _ordered(fw, found)]
             for fw, found in hits.items() if found}
    return {"frameworks": {fw: {**FRAMEWORKS[fw], "items": items.get(fw, [])} for fw in KEYS},
            "context": context(layers, items),
            "note": ("Crosswalks are ScopeGuard's own mapping, through each finding's ASVS requirements and CWE. "
                     "A framework id with no finding was not necessarily checked.")}


def summary(cw: Mapping[str, Any] | None) -> dict[str, list[str]]:
    """Compact view for APIs: per framework, the ids with findings."""
    if not cw:
        return {}
    return {fw: [x["id"] for x in data.get("items") or []]
            for fw, data in (cw.get("frameworks") or {}).items() if data.get("items")}


def _cell(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "/").replace("\n", " ")


def rows(cw: Mapping[str, Any] | None) -> list[list[str]]:
    """[framework, version, items with findings] rows (only frameworks with findings)."""
    out = []
    for fw, data in ((cw or {}).get("frameworks") or {}).items():
        if not data.get("items"):
            continue
        listed = "; ".join(f"{x['name']} ({x['findings']})" for x in data["items"])
        out.append([data.get("name", fw), data.get("version", ""), listed])
    return out


def markdown_lines(cw: Mapping[str, Any] | None) -> list[str]:
    """``## Security framework crosswalk`` block (empty without data)."""
    if not cw or not cw.get("frameworks"):
        return []
    lines = ["## Security framework crosswalk", "", f"_{cw.get('note', '')}_", "",
             "| Framework | Version | Items with findings (count) |", "|---|---|---|"]
    lines += [f"| {_cell(a)} | {_cell(b)} | {_cell(c)} |" for a, b, c in rows(cw)]
    lines += ["", "**How this scan relates to each framework**", ""]
    lines += [f"- **{_cell(c['framework'])}:** {_cell(c['text'])}" for c in cw.get("context") or []]
    lines.append("")
    return lines
