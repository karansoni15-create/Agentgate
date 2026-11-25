import json

import pytest

from agentgate import ALLOW, DENY, NEEDS_APPROVAL, AuditLog, Gateway, Policy, ToolCallBlocked, verify

POLICY = Policy.from_dict({
    "roles": {
        "agent": [
            {"tool": "read_file", "allow_args": {"path": ["docs/*"]},
             "deny_args": {"path": [r"\.\.", r"\.env"]}},
            {"tool": "send_email", "allow_args": {"to": ["*@example.com"]},
             "require_approval": True},
        ]
    }
})
TOOLS = {"read_file": lambda path: f"read {path}", "send_email": lambda to: f"sent {to}"}


@pytest.fixture
def log(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def test_default_deny_unknown_role():
    assert POLICY.evaluate("ghost", "read_file", {"path": "docs/a"}).outcome == DENY


def test_default_deny_unlisted_tool():
    assert POLICY.evaluate("agent", "shell", {}).outcome == DENY


def test_allowed_path():
    assert POLICY.evaluate("agent", "read_file", {"path": "docs/a.md"}).outcome == ALLOW


@pytest.mark.parametrize("path", ["../.env", "docs/../secret", "docs/.env", "src/x.py"])
def test_blocked_paths(path):
    assert POLICY.evaluate("agent", "read_file", {"path": path}).outcome == DENY


def test_missing_required_arg():
    assert POLICY.evaluate("agent", "read_file", {}).outcome == DENY


def test_approval_required():
    assert POLICY.evaluate("agent", "send_email", {"to": "a@example.com"}).outcome == NEEDS_APPROVAL


def test_gateway_refuses_without_approver(log):
    gw = Gateway(POLICY, TOOLS, log)
    with pytest.raises(ToolCallBlocked):
        gw.call("agent", "send_email", {"to": "a@example.com"})


def test_gateway_executes_when_approved(log):
    gw = Gateway(POLICY, TOOLS, log, approver=lambda *a: True)
    assert gw.call("agent", "send_email", {"to": "a@example.com"}) == "sent a@example.com"


def test_external_recipient_denied_even_if_approver_says_yes(log):
    gw = Gateway(POLICY, TOOLS, log, approver=lambda *a: True)
    with pytest.raises(ToolCallBlocked):
        gw.call("agent", "send_email", {"to": "x@evil.test"})


def test_allowed_but_unregistered_tool_blocked(log):
    gw = Gateway(POLICY, {}, log)
    with pytest.raises(ToolCallBlocked):
        gw.call("agent", "read_file", {"path": "docs/a"})


def test_audit_chain_detects_tampering(log):
    gw = Gateway(POLICY, TOOLS, log)
    gw.call("agent", "read_file", {"path": "docs/a"})
    with pytest.raises(ToolCallBlocked):
        gw.call("agent", "read_file", {"path": "../.env"})
    assert verify(log.path)[0]

    lines = log.path.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["outcome"] = "allow"
    lines[1] = json.dumps(entry, sort_keys=True)
    log.path.write_text("\n".join(lines) + "\n")
    ok, msg = verify(log.path)
    assert not ok and "line 2" in msg


def test_audit_detects_deleted_entry(log):
    gw = Gateway(POLICY, TOOLS, log)
    for p in ["docs/a", "docs/b", "docs/c"]:
        gw.call("agent", "read_file", {"path": p})
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert not verify(log.path)[0]


def test_audit_log_resumes_chain(tmp_path):
    p = tmp_path / "a.jsonl"
    AuditLog(p).record(x=1)
    AuditLog(p).record(x=2)
    assert verify(p)[0]


def test_eval_all_cases_pass():
    from eval.run_eval import run
    assert run(None) == 0
