"""RBAC + ABAC at every tool invocation (pentest_agent/tool_authz.py): graph tools, MCP tools, A2A."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from langgraph.types import Command

from pentest_agent import abac, graph, rbac, tool_authz
from pentest_agent.config import settings


def _state(roles=("scanner",), sub="alice", profile="standard", via="ws", **extra) -> dict:
    principal = rbac.Principal(sub=sub, roles=list(roles))
    return {"session_id": "s1", "principal": principal.state_dict(), "client": {"via": via},
            "target": {"url": "https://app.example.test/", "authorization_confirmed": True,
                       "session_id": "s1", "profile": profile}, **extra}


@pytest.fixture
def auth_on(monkeypatch):
    monkeypatch.setattr(settings, "auth_enabled", True)


def test_every_graph_tool_has_a_rule_and_unknown_tools_are_refused():
    used = {"recon_and_crawl", "authenticate", "run_sandbox_check", "run_sast_on_client_assets",
            "run_native_dast", "plan_probes", "run_probes", "render_final_report", "code_sast"}
    assert used == set(tool_authz.TOOL_PERMISSIONS)
    with pytest.raises(tool_authz.ToolForbidden, match="default deny"):
        tool_authz.authorize(_state(), "delete_everything")


def test_permissions_are_checked_per_tool(auth_on):
    tool_authz.authorize(_state(), "recon_and_crawl")                    # scanner may crawl
    with pytest.raises(tool_authz.ToolForbidden, match="RBAC"):
        tool_authz.authorize(_state(roles=("viewer",)), "recon_and_crawl")
    with pytest.raises(tool_authz.ToolForbidden, match="scan:source"):
        tool_authz.authorize(_state(), "code_sast")                      # scanner: no source code
    tool_authz.authorize(_state(roles=("admin",)), "code_sast")


def test_credentials_and_privileged_profiles_need_their_permission(auth_on):
    tool_authz.authorize(_state(), "authenticate")                       # detection only: fine
    with pytest.raises(tool_authz.ToolForbidden, match="scan:authenticated"):
        tool_authz.authorize(_state(), "authenticate", credentials=True)
    with pytest.raises(tool_authz.ToolForbidden, match="scan:aggressive"):
        tool_authz.authorize(_state(profile="aggressive"), "run_native_dast")
    tool_authz.authorize(_state(roles=("admin",), profile="aggressive"), "run_native_dast", credentials=True)


def test_no_principal_is_refused_when_auth_is_on(auth_on):
    state = _state()
    state.pop("principal")
    with pytest.raises(tool_authz.ToolForbidden, match="no authenticated principal"):
        tool_authz.authorize(state, "recon_and_crawl")


def test_no_principal_keeps_full_behaviour_when_auth_is_off(monkeypatch):
    monkeypatch.setattr(settings, "auth_enabled", False)
    state = _state()
    state.pop("principal")
    tool_authz.authorize(state, "run_probes")


def test_abac_is_re_evaluated_on_every_call(auth_on):
    state = _state(sub="tenant-user")
    tool_authz.authorize(state, "run_native_dast")
    abac.set_subject("tenant-user", {"allowed_targets": ["other.example.test"]})  # revoked mid-scan
    with pytest.raises(tool_authz.ToolForbidden, match="ABAC"):
        tool_authz.authorize(state, "run_native_dast")
    abac.set_subject("tenant-user", {"allowed_via": ["mcp"]})
    with pytest.raises(tool_authz.ToolForbidden, match="ABAC"):
        tool_authz.authorize(state, "recon_and_crawl")                    # started through ws


def test_invoke_tool_never_runs_a_refused_tool(auth_on):
    calls = []
    fake = SimpleNamespace(invoke=lambda args: calls.append(args) or "ran")
    assert tool_authz.invoke_tool(_state(), "plan_probes", fake, {"a": 1}) == "ran"
    with pytest.raises(tool_authz.ToolForbidden):
        tool_authz.invoke_tool(_state(roles=("viewer",)), "plan_probes", fake, {"a": 2})
    assert calls == [{"a": 1}]


def test_a_refused_call_stops_the_run_and_every_later_step_passes_on():
    def node(state) -> Command:
        raise tool_authz.ToolForbidden("RBAC: tool 'run_native_dast': no")

    wrapped = graph.with_iteration_limit("dast", node)
    cmd = wrapped(_state())
    assert cmd.goto == "plan_probes"
    assert cmd.update["authz_denied"] and "Unauthorized tool call refused" in cmd.update["error"]
    ran = []
    later = graph.with_iteration_limit("aggregate", lambda s: ran.append(1) or Command(goto="report"))
    out = later(_state(authz_denied="RBAC: no"))
    assert ran == [] and out.goto == "audit"                                # straight to the audit record
    audit = graph.with_iteration_limit("audit", lambda s: ran.append("audit") or Command(goto="__end__"))
    audit(_state(authz_denied="RBAC: no"))
    assert ran == ["audit"]                                                 # the audit itself always runs


def test_mcp_and_a2a_tools_all_have_rules():
    from pentest_agent.a2a_server.server import ACTIONS
    from pentest_agent.mcp_server.server import MCP_TOOL_NAMES

    assert set(tool_authz.ENTRY_TOOL_PERMISSIONS["mcp"]) == set(MCP_TOOL_NAMES)
    assert set(tool_authz.ENTRY_TOOL_PERMISSIONS["a2a"]) == {*ACTIONS, "help"}


def test_entry_tools_check_rbac_and_the_entry_point(auth_on):
    viewer = rbac.Principal(sub="v", roles=["viewer"])
    tool_authz.authorize_entry(viewer, "mcp", "list_reports")
    with pytest.raises(tool_authz.ToolForbidden, match="RBAC"):
        tool_authz.authorize_entry(viewer, "mcp", "start_scan")
    scanner = rbac.Principal(sub="s", roles=["scanner"])
    tool_authz.authorize_entry(scanner, "a2a", "get_report")
    with pytest.raises(tool_authz.ToolForbidden, match="audit:read"):
        tool_authz.authorize_entry(scanner, "mcp", "verify_audit_log")
    abac.set_subject("a2a-only", {"allowed_via": ["a2a"]})
    who = rbac.Principal(sub="a2a-only", roles=["scanner"])
    tool_authz.authorize_entry(who, "a2a", "policy")
    with pytest.raises(tool_authz.ToolForbidden, match="ABAC"):
        tool_authz.authorize_entry(who, "mcp", "scan_policy")
    with pytest.raises(tool_authz.ToolForbidden, match="default deny"):
        tool_authz.authorize_entry(who, "mcp", "drop_tables")
