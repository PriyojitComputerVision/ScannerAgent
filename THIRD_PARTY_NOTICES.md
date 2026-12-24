# Third-party notices

ScopeGuard (`pentest-agent`) depends on the open-source packages below. They are not part of ScopeGuard: pip installs
them separately, unmodified, and each keeps its own license and copyright (see the package's own LICENSE file,
included in its distribution and listed on [PyPI](https://pypi.org/)). ScopeGuard itself is Copyright 2026 Priyojit
Chakraborty under the [Apache License, Version 2.0](LICENSE).

None of them is under a strong copyleft license (GPL, LGPL or AGPL). `certifi`, `meteorjson` and `pathspec` use the
Mozilla Public License 2.0, a file-level license that only applies to changes made to their own files; ScopeGuard
uses them unmodified.

Runtime dependencies of `pentest-agent` 0.3.33 (123 packages, generated from the installed package metadata;
versions are those resolved in `uv.lock`, an installation may resolve others). The MCP chatbot in `chatbots/` is a
separate project with its own dependencies and is not part of the PyPI package.

Optional extra `postgres` (`pip install "pentest-agent[postgres]"`, PostgreSQL checkpoint store; not installed by
default and not counted above): `browser` adds `playwright` (Apache-2.0) and `greenlet` (MIT), which drive the
browser already installed (Microsoft Edge / Google Chrome, under their own licenses); `postgres` adds
`langgraph-checkpoint-postgres` (MIT) and `psycopg`, `psycopg-binary` and
`psycopg-pool` (LGPL-3.0-only). ScopeGuard uses the psycopg packages unmodified, as separate libraries that pip
installs and Python imports; you can replace them with any compatible version.

**OWASP ASVS data.** `src/scopeguard/asvs.py` lists the requirement ids and levels of the OWASP Application Security
Verification Standard 5.0.0 (© OWASP Foundation, [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/),
[github.com/OWASP/ASVS](https://github.com/OWASP/ASVS)). No requirement text is copied: the one-line summaries and
the finding-to-requirement mapping are ScopeGuard's own (see [docs/ASVS.md](docs/ASVS.md)).

**Security framework ids.** `src/scopeguard/frameworks.py` uses ids, short names and links (no body text) from:
OWASP Top 10:2025 (incl. its per-category CWE lists), Web Security Testing Guide v4.2, Top 10 Proactive Controls
2024, Cheat Sheet Series, Top 10 for LLM Applications 2025, AI Security Verification Standard 1.01, SAMM 2.0 and
MASVS 2 (© OWASP Foundation, [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)); NIST SP 800-53
Rev. 5 and the NIST Cybersecurity Framework 2.0 (U.S. government works, not subject to copyright in the United
States); CIS Critical Security Controls v8.1 (control numbers and titles only; © Center for Internet Security,
[CC BY-NC-ND 4.0](https://creativecommons.org/licenses/by-nc-nd/4.0/); CIS Controls® is a trademark of CIS,
which does not endorse ScopeGuard). The mapping between them is ScopeGuard's own (see
[docs/FRAMEWORKS.md](docs/FRAMEWORKS.md)).

| Package | Version | License |
| --- | --- | --- |
| a2a-sdk | 1.3.1 | Apache-2.0 |
| aiofiles | 25.1.0 | Apache-2.0 |
| aiologic | 0.17.1 | ISC |
| aiosqlite | 0.22.1 | MIT |
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.16.0 | MIT |
| ast_serialize | 0.13.1 | MIT |
| attrs | 26.1.0 | MIT |
| bandit | 1.9.4 | Apache-2.0 |
| beautifulsoup4 | 4.15.0 | MIT |
| boolean.py | 5.0 | BSD-2-Clause |
| CacheControl | 0.15.0 | Apache-2.0 |
| certifi | 2026.11.20 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| charset-normalizer | 3.5.2 | MIT |
| click | 8.5.1 | BSD-3-Clause |
| colorama | 0.4.6 | BSD |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| culsans | 0.11.0 | ISC |
| cyclonedx-python-lib | 11.13.0 | Apache-2.0 |
| defusedxml | 0.7.1 | PSF-2.0 |
| distro | 1.9.0 | Apache-2.0 |
| fastapi | 0.168.0 | MIT |
| google-api-core | 2.44.0 | Apache-2.0 |
| google-auth | 2.63.1 | Apache-2.0 |
| googleapis-common-protos | 1.76.0 | Apache-2.0 |
| groq | 1.7.0 | Apache-2.0 |
| h11 | 0.16.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httpcore2 | 2.16.2 | BSD-3-Clause |
| httpx | 0.29.0 | BSD |
| httpx2 | 2.16.2 | BSD-3-Clause |
| idna | 3.20 | BSD-3-Clause |
| json-rpc | 1.15.0 | MIT |
| jsonpatch | 1.48 | BSD-3-Clause |
| jsonpath-python | 1.1.6 | MIT |
| jsonpointer | 3.12 | BSD-3-Clause |
| jsonschema | 4.26.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| langchain | 1.6.0 | MIT |
| langchain-core | 1.9.5 | MIT |
| langchain-groq | 1.2.1 | MIT |
| langchain-openrouter | 0.3.0 | MIT |
| langchain-protocol | 0.0.22 | MIT |
| langchain-text-splitters | 1.2.0 | MIT |
| langgraph | 1.3.3 | MIT |
| langgraph-checkpoint | 4.3.2 | MIT |
| langgraph-checkpoint-sqlite | 3.2.0 | MIT |
| langgraph-prebuilt | 1.1.3 | MIT |
| langgraph-sdk | 0.4.17 | MIT |
| langsmith | 0.16.12 | MIT |
| librt | 0.17.0 | MIT |
| license-expression | 30.4.4 | Apache-2.0 |
| lxml | 6.2.1 | BSD-3-Clause |
| mando | 0.7.1 | MIT |
| Markdown | 3.11.4 | BSD-3-Clause |
| markdown-it-py | 4.3.0 | MIT |
| mcp | 2.3.0 | MIT |
| mcp-types | 2.3.0 | MIT |
| mdurl | 0.1.2 | MIT |
| meteorjson | 3.13.0 | MPL-2.0 AND (Apache-2.0 OR MIT) |
| msgpack | 1.2.4 | Apache-2.0 |
| mypy | 2.4.1 | MIT |
| mypy_extensions | 1.2.0 | MIT |
| openrouter | 1.3.213 | Apache-2.0 |
| opentelemetry-api | 1.45.2 | Apache-2.0 |
| ormsgpack | 1.13.1 | Apache-2.0 OR MIT |
| packageurl-python | 0.17.6 | MIT |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause |
| pathspec | 1.1.1 | MPL-2.0 |
| pip | 26.3 | MIT |
| pip-requirements-parser | 32.0.1 | MIT |
| pip_api | 0.0.35 | Apache-2.0 |
| pip_audit | 2.10.1 | Apache-2.0 |
| platformdirs | 4.14.9 | MIT |
| proto-plus | 1.29.0 | Apache-2.0 |
| protobuf | 7.36.2 | 3-Clause BSD License |
| py-serializable | 2.2.0 | Apache-2.0 |
| pyasn1 | 0.6.5 | BSD-2-Clause |
| pyasn1_modules | 0.4.2 | BSD |
| pycparser | 3.12 | BSD-3-Clause |
| pycryptodome | 4.7.0 | BSD-2-Clause AND Unlicense AND MIT |
| pydantic | 2.14.4 | MIT |
| pydantic-settings | 2.16.4 | MIT |
| pydantic_core | 2.50.5 | MIT |
| Pygments | 2.21.0 | BSD-2-Clause |
| PyJWT | 2.15.1 | MIT |
| pyparsing | 3.3.3 | MIT |
| python-docx | 1.2.0 | MIT |
| python-dotenv | 1.2.4 | BSD-3-Clause |
| python-multipart | 0.0.34 | Apache-2.0 |
| pywin32 | 312 | PSF-2.0 |
| PyYAML | 6.0.4 | MIT |
| radon | 6.0.1 | MIT |
| referencing | 0.37.0 | MIT |
| requests | 2.34.2 | Apache-2.0 |
| requests-toolbelt | 1.0.0 | Apache-2.0 |
| rich | 15.0.0 | MIT |
| rpds-py | 2026.9.1 | MIT |
| ruff | 0.17.7 | MIT |
| segno | 1.6.6 | BSD-3-Clause |
| six | 1.17.0 | MIT |
| sniffio | 1.3.1 | MIT; Apache-2.0 |
| sortedcontainers | 2.4.0 | Apache-2.0 |
| soupsieve | 4.1.3 | MIT |
| sqlite-vec | 0.1.9 | MIT; Apache License; Version 2.0 |
| sse-starlette | 3.7.1 | BSD-3-Clause |
| starlette | 1.10.0 | BSD-3-Clause |
| stevedore | 5.10.0 | Apache-2.0 |
| tenacity | 9.2.1 | Apache-2.0 |
| tomli | 2.5.0 | MIT |
| tomli_w | 1.2.0 | MIT |
| truststore | 0.10.5 | MIT |
| typing-inspection | 0.4.5 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| urllib3 | 2.8.0 | MIT |
| uuid_utils | 0.19.0 | BSD-3-Clause |
| uvicorn | 0.54.0 | BSD-3-Clause |
| websockets | 17.4 | BSD-3-Clause |
| wrapt | 2.5.2 | BSD-2-Clause |
| xxhash | 4.1.0 | BSD-2-Clause |
| zstandard | 0.25.0 | BSD-3-Clause |

Python itself is distributed under the [PSF License](https://docs.python.org/3/license.html).

## Font metrics in the PDF writer

`src/scopeguard/pdf_fonts.py` holds the glyph widths of the PDF core fonts (Helvetica, Helvetica-Bold,
Helvetica-Oblique, Courier), taken from Adobe's Core 14 AFM metrics files; only the widths are kept,
ordered by WinAnsi code. The fonts themselves are not embedded: PDF viewers supply them. Adobe's notice,
which these files require to be kept:

> Copyright (c) 1985, 1987, 1989, 1990, 1997 Adobe Systems Incorporated. All Rights Reserved.
> This file and the 14 PostScript(R) AFM files it accompanies may be used, copied, and distributed for
> any purpose and without charge, with or without modification, provided that all copyright notices are
> retained; that the AFM files are not distributed without this file; that all modifications to this
> file or any of the AFM files are prominently noted in the modified file(s); and that this paragraph is
> not modified. Adobe Systems has no responsibility or obligation to support the use of the AFM files.
