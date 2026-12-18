"""Report folders deleted by hand: ``pentest-audit acknowledge-missing`` records them in the chain
(audited, HMAC-chained), so ``verify --reports-dir`` passes; modified files stay flagged."""
from __future__ import annotations

import shutil

import pytest

from scopeguard import audit

KEY = "k" * 32


def _scan(tmp_path, name, *, trail=None, key=KEY):
    folder = tmp_path / "reports" / name
    folder.mkdir(parents=True)
    files = {}
    for file in ("report.md", "report.json"):
        (folder / file).write_text(f"{name} {file}", encoding="utf-8")
        files[file] = audit.file_sha256(folder / file)
    rec = {"event": "scan", "session_id": name, "report": {"folder": name, "files": files}}
    if trail:
        rec["trail"] = trail
    audit.append(rec, tmp_path / "audit.jsonl", key)
    return folder


@pytest.fixture
def chain(tmp_path):
    kept = _scan(tmp_path, "kept")
    gone = _scan(tmp_path, "gone")
    return tmp_path, kept, gone


def test_a_folder_deleted_by_hand_fails_until_acknowledged(chain):
    tmp, _, gone = chain
    shutil.rmtree(gone)
    log, reports = tmp / "audit.jsonl", tmp / "reports"
    before = audit.verify(log, KEY, reports)
    assert not before["ok"] and before["missing_report_files"] == 2

    res = audit.acknowledge_missing(log, KEY, reports)
    assert res["ok"] and res["written"] == 1 and list(res["folders"]) == ["gone"]
    after = audit.verify(log, KEY, reports)
    assert after["ok"], after["problems"]
    assert after["report_files_removed_by_retention"] == 2

    last = audit.read(log)[-1]
    assert last["event"] == audit.REPORT_DELETED_EVENT
    assert last[audit.REPORT_DELETED_EVENT]["why"] == audit.REMOVED_OUTSIDE
    assert last["alg"] == "hmac-sha256"
    # a second run finds nothing new
    assert audit.acknowledge_missing(log, KEY, reports)["written"] == 0


def test_a_modified_report_is_never_acknowledged(chain):
    tmp, kept, gone = chain
    shutil.rmtree(gone)
    (kept / "report.md").write_text("changed", encoding="utf-8")
    log, reports = tmp / "audit.jsonl", tmp / "reports"
    audit.acknowledge_missing(log, KEY, reports)
    res = audit.verify(log, KEY, reports)
    assert not res["ok"]
    assert res["problems"] == ["record 1: report file kept/report.md was modified"]


def test_a_partly_deleted_folder_records_only_the_missing_file(chain):
    tmp, kept, _ = chain
    (kept / "report.json").unlink()
    listed = audit.read(tmp / "audit.jsonl")[0]["report"]["files"]["report.json"]
    res = audit.acknowledge_missing(tmp / "audit.jsonl", KEY, tmp / "reports")
    assert res["folders"] == {"kept": [{"report.json": listed}]}
    assert audit.verify(tmp / "audit.jsonl", KEY, tmp / "reports")["ok"]


def test_a_folder_name_reused_by_two_scans_is_acknowledged_in_both_versions(tmp_path):
    folder = _scan(tmp_path, "simulated-1")
    (folder / "report.md").write_text("second run", encoding="utf-8")
    files = {"report.md": audit.file_sha256(folder / "report.md")}
    audit.append({"event": "scan", "report": {"folder": "simulated-1", "files": files}},
                 tmp_path / "audit.jsonl", KEY)
    shutil.rmtree(folder)
    res = audit.acknowledge_missing(tmp_path / "audit.jsonl", KEY, tmp_path / "reports")
    assert res["written"] == 2 and len(res["folders"]["simulated-1"]) == 2
    assert audit.verify(tmp_path / "audit.jsonl", KEY, tmp_path / "reports")["ok"]


def test_dry_run_writes_nothing(chain):
    tmp, _, gone = chain
    shutil.rmtree(gone)
    log = tmp / "audit.jsonl"
    res = audit.acknowledge_missing(log, KEY, tmp / "reports", dry_run=True)
    assert res["written"] == 0 and list(res["folders"]) == ["gone"]
    assert len(audit.read(log)) == 2


def test_an_hmac_chain_needs_its_key(chain):
    tmp, _, gone = chain
    shutil.rmtree(gone)
    res = audit.acknowledge_missing(tmp / "audit.jsonl", None, tmp / "reports")
    assert not res["ok"] and "AUDIT_HMAC_KEY" in res["error"]
    assert len(audit.read(tmp / "audit.jsonl")) == 2


def test_a_broken_chain_is_not_papered_over(chain):
    tmp, _, gone = chain
    shutil.rmtree(gone)
    log = tmp / "audit.jsonl"
    lines = log.read_text(encoding="utf-8").splitlines()
    log.write_text(lines[0].replace('"kept"', '"edited"', 1) + "\n" + lines[1] + "\n", encoding="utf-8")
    res = audit.acknowledge_missing(log, KEY, tmp / "reports")
    assert not res["ok"] and res["problems"]
    assert len(audit.read(log)) == 2


def test_the_code_trail_is_acknowledged_the_same_way(tmp_path):
    gone = _scan(tmp_path, "upload-abc", trail="code")
    shutil.rmtree(gone)
    res = audit.acknowledge_missing(tmp_path / "audit.jsonl", KEY, tmp_path / "reports", trail="code")
    assert res["written"] == 1
    assert audit.read(tmp_path / "audit.jsonl")[-1]["trail"] == "code"
    assert audit.verify(tmp_path / "audit.jsonl", KEY, tmp_path / "reports")["ok"]


def test_the_cli_acknowledges_and_verify_then_passes(chain, monkeypatch, capsys):
    tmp, _, gone = chain
    shutil.rmtree(gone)
    monkeypatch.setenv("AUDIT_HMAC_KEY", KEY)
    log, reports = str(tmp / "audit.jsonl"), str(tmp / "reports")
    assert audit.main(["--path", log, "verify", "--reports-dir", reports]) == 1
    assert "acknowledge-missing" in capsys.readouterr().out
    assert audit.main(["--path", log, "acknowledge-missing", "--reports-dir", reports]) == 0
    assert "recorded 1 folder(s)" in capsys.readouterr().out
    assert audit.main(["--path", log, "verify", "--reports-dir", reports]) == 0
