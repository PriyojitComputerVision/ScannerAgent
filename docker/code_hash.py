"""Fingerprint of the code a Docker image runs, so pytest runs once per code version (stdlib only).

The image build (stage ``test``) runs pytest and then ``code_hash.py stamp FILE`` writes this
fingerprint; the final image keeps only that stamp. On every start ``docker/entrypoint.sh`` runs
``code_hash.py check FILE``: the same code = the tests already passed for it, so they are skipped;
other code (for example a folder mounted over /app/src) = exit 3, the image must be rebuilt so the
tests run for that code.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path("/app")
# Everything the server runs or reads that the tests cover. tests/ itself is not in the final image.
TREES = ("src", "prompts", "k8s")
FILES = ("pyproject.toml", "uv.lock", "golden/golden_dataset.json")
SKIP_PARTS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}


def _files(root: Path) -> list[Path]:
    found = [root / name for name in FILES if (root / name).is_file()]
    for tree in TREES:
        base = root / tree
        if base.is_dir():
            found += [p for p in base.rglob("*")
                      if p.is_file() and not SKIP_PARTS & set(p.parts) and p.suffix not in (".pyc", ".pyo")]
    return sorted(found, key=lambda p: p.relative_to(root).as_posix())


def fingerprint(root: Path = ROOT) -> str:
    """SHA-256 over every file's path and content (paths with / separators, sorted)."""
    digest = hashlib.sha256()
    for path in _files(root):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def stamp(target: Path, root: Path = ROOT, summary: str = "") -> None:
    target.write_text(json.dumps({"sha256": fingerprint(root), "tested_at": datetime.now(UTC).isoformat(
        timespec="seconds"), "summary": summary.strip()[-300:]}) + "\n", encoding="utf-8")


def check(target: Path, root: Path = ROOT) -> int:
    """0 = these tests already passed for this code; 3 = no stamp or other code."""
    try:
        recorded = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print(f"   no test stamp at {target}: rebuild the image (docker build) so pytest runs for this code")
        return 3
    current = fingerprint(root)
    if recorded.get("sha256") != current:
        print("   the code differs from the code tested when the image was built "
              f"({recorded.get('sha256', '')[:12]} tested, {current[:12]} here): rebuild the image")
        return 3
    print(f"   pytest already passed for this code at build time ({recorded.get('tested_at')}; "
          f"{recorded.get('summary') or 'all tests passed'}): skipped")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] in ("stamp", "check"):
        target = Path(argv[1])
        if argv[0] == "stamp":
            stamp(target, summary=" ".join(argv[2:]))
            return 0
        return check(target)
    print("usage: code_hash.py stamp FILE [summary...] | check FILE", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
