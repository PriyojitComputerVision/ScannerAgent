# Legal: terms of use, disclaimer and liability

ScopeGuard (`pentest-agent`) is Copyright 2026 Priyojit Chakraborty and licensed under the
[Apache License, Version 2.0](LICENSE); see [NOTICE](NOTICE). This applies to every version published
so far (0.1.0, 0.2.0, 0.3.0, 0.3.1, 0.3.2, 0.3.3, 0.3.4, 0.3.5, 0.3.6, 0.3.7, 0.3.8, 0.3.9, 0.3.10, 0.3.11, 0.3.12, 0.3.13, 0.3.14, 0.3.15, 0.3.16, 0.3.17, 0.3.18, 0.3.19, 0.3.20, 0.3.21, 0.3.22, 0.3.23, 0.3.24, 0.3.25, 0.3.26, 0.3.27, 0.3.28, 0.3.29, 0.3.30, 0.3.31, 0.3.32, 0.3.33, 0.3.34, 0.3.35, 0.3.36, 0.3.37, 0.3.38) and to every later version, on GitHub and on PyPI.

This page explains how the software may be used. It does not replace the license: where they differ,
the license decides. It is not legal advice; ask a lawyer about your own situation.

## 1. Authorized use only

ScopeGuard is a security testing tool. Scan only systems that you own, or that you have **explicit
permission** to test from whoever owns them, preferably in writing, for the scope (hosts, time,
methods) you will use. The software refuses to start a scan without that confirmation
(`--i-have-authorization` or `authorization_confirmed: true`); giving it means you have that
permission.

Testing systems without permission is a crime in most countries, for example under:

- India: the Information Technology Act, 2000 (sections 43 and 66);
- United States: the Computer Fraud and Abuse Act (18 U.S.C. 1030);
- United Kingdom: the Computer Misuse Act 1990;
- European Union member states: laws implementing Directive 2013/40/EU on attacks against information systems.

This list is not complete. You are responsible for knowing and following the law that applies to you,
to the target and to any network in between.

## 2. Your responsibility

You decide what is scanned, with which profile, credentials and source code, and what is done with the
results. Findings are leads that need manual verification, not proof of a vulnerability. Do not use
ScopeGuard, or anything it finds, to harm a system, its users or their data, or to access data you are
not entitled to see. Report vulnerabilities you find in someone else's system to its owner responsibly.

Running ScopeGuard on a computer you do not own (for example a company laptop) may also need the
permission of that computer's owner: check your organisation's IT and security policies first.

## 3. No warranty

ScopeGuard is provided **"as is"**, without warranties or conditions of any kind, express or implied,
including any warranty that it finds every vulnerability, that its findings are correct, or that it is
fit for a particular purpose (Apache License 2.0, section 7). A scan with no findings does not mean a
system is secure.

## 4. Limitation of liability

To the extent the law allows, Priyojit Chakraborty and any contributor are not liable for any damage
arising from the use of, or inability to use, ScopeGuard: including damage to systems or data, service
interruption, loss of data or profits, or legal consequences of unauthorized testing (Apache License
2.0, section 8).

## 5. Data and third-party services

- **LLM providers.** With an API key configured, parts of the scan data (for example finding titles,
  crawled paths and summaries; never stored credentials) are sent to the LLM provider you chose (Groq or
  OpenRouter, and through OpenRouter to the model's provider). Their own terms and privacy policies
  apply. Without a key ScopeGuard runs fully offline.
- **Tracing.** LangSmith tracing is off unless you enable it; traced inputs and outputs are redacted.
- **Your data stays with you.** Reports, audit logs, keys and uploaded source code are kept in your
  working folder; nothing is sent to the author.
- Do not scan or upload data you are not allowed to process, and follow the data-protection law that
  applies to it (for example India's Digital Personal Data Protection Act, 2023, or the GDPR).

## 6. Third-party software and trademarks

ScopeGuard depends on third-party packages that keep their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Names such as Groq, OpenRouter, LangChain,
LangGraph, Microsoft, Windows, GitHub and Kubernetes are trademarks of their owners; ScopeGuard is not
affiliated with or endorsed by them.

## 7. Export and sanctions

Security software may be subject to export-control and sanctions law in your country. You are
responsible for complying with it when you use, copy or share ScopeGuard.

## 8. Security issues in ScopeGuard itself

Please report them privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## 9. Contact

Questions about licensing or permissions: open an issue on
[GitHub](https://github.com/PriyojitComputerVision/ScannerAgent/issues) or contact the author through
the author's GitHub profile.
