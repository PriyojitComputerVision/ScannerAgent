"""No cross-account leaks on the chat page: one scanner identity serves several accounts, so the
backend scopes conversations, scans, reports and uploads to the account that made them."""
from __future__ import annotations

import json

import scopeguard_common as sc


def test_a_conversation_keeps_its_first_tenant():
    assert sc.set_thread_tenant("t1", "account:ann")
    assert sc.set_thread_tenant("t1", "account:ann")
    assert not sc.set_thread_tenant("t1", "account:bob")  # bob cannot take ann's conversation
    assert sc.tenant_of("t1") == "account:ann"
    assert sc.tenant_of("unknown") == sc.LOCAL_TENANT


def test_scan_ids_belong_to_the_tenant_that_started_them():
    sc.note_tool_result("account:ann", "start_scan", [{"type": "text", "text": json.dumps({"scan_id": "mcp-aaa"})}])
    sc.note_tool_result("account:ann", "upload_code", json.dumps({"upload_id": "up123"}))
    assert sc.owns("account:ann", "mcp-aaa") and sc.owns("account:ann", "up123")
    assert not sc.owns("account:bob", "mcp-aaa")
    for tool in ("get_scan", "watch_scan", "cancel_scan", "submit_sign_in", "skip_sign_in"):
        assert sc.tenant_scan_problem("account:bob", tool, {"scan_id": "mcp-aaa"})
        assert sc.tenant_scan_problem("account:ann", tool, {"scan_id": "mcp-aaa"}) is None
    assert sc.tenant_scan_problem("account:bob", "get_report", {"session_id": "mcp-aaa"})
    assert sc.tenant_scan_problem("account:bob", "start_scan", {"upload_id": "up123"})
    assert sc.tenant_scan_problem("account:ann", "start_scan", {"upload_id": "up123"}) is None


def test_lists_keep_only_the_tenants_own_entries():
    sc.note_owned("account:ann", "mcp-aaa")
    listing = [{"type": "text", "text": json.dumps([{"scan_id": "mcp-aaa", "target_url": "https://a.example"},
                                                     {"scan_id": "mcp-bbb", "target_url": "https://b.example"}])}]
    own = json.loads(sc.filter_listing("account:ann", listing))
    assert [i["scan_id"] for i in own] == ["mcp-aaa"]
    assert json.loads(sc.filter_listing("account:bob", listing)) == []
    reports = json.dumps([{"session_id": "mcp-bbb"}, {"session_id": "ws-1"}])
    assert json.loads(sc.filter_listing("account:ann", reports)) == []


def test_terminal_chat_is_not_scoped():
    assert sc.owns(sc.LOCAL_TENANT, "anything")
    assert sc.tenant_scan_problem(sc.LOCAL_TENANT, "get_scan", {"scan_id": "mcp-x"}) is None
