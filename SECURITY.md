# Security policy

## Reporting a vulnerability in ScopeGuard

Please **do not** open a public issue for a security problem in ScopeGuard itself. Report it privately
through GitHub's private vulnerability reporting:
[Security > Report a vulnerability](https://github.com/PriyojitComputerVision/ScannerAgent/security/advisories/new).

Include what you found, how to reproduce it (affected version, configuration, steps), and its impact.
You will get an acknowledgement, and a fix and advisory once it is confirmed. Please give reasonable
time to fix it before any public disclosure.

In scope: the scanner and agent (`pentest_agent`, `scopeguard`), its sandbox, guardrails, API, MCP and A2A
endpoints, the console, the chatbot, and the published PyPI package. Out of scope: findings ScopeGuard
reports about *your* target (those go to the target's owner) and vulnerabilities in third-party
dependencies (report them upstream; tell us if ScopeGuard is affected).

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | yes |
| 0.2.x and older | no: please upgrade (`pip install -U pentest-agent`) |

## Using ScopeGuard safely

Scan only systems you own or are authorized to test; see [LEGAL.md](LEGAL.md).
