import json

import pytest

from agentgate import (ALLOW, DENY, NEEDS_APPROVAL, AuditLog, Gateway, Policy, Principal,
                       TokenService, ToolCallBlocked, verify)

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

TOKENS = TokenService.with_generated_key()


def principal(role="agent", tenant="acme", sub="a1"):
    """A verified principal, built directly for policy-level tests."""
    return Principal(sub=sub, tenant=tenant, role=role, jti="j1", exp=1 << 40)


def tok(role="agent", tenant="acme", sub="a1"):
    """A genuine signed token, for gateway-level tests."""
    return TOKENS.issue(sub=sub, tenant=tenant, role=role)


P = principal()


@pytest.fixture
def log(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def test_default_deny_unknown_role():
    assert POLICY.evaluate(principal(role="ghost"), "read_file", {"path": "docs/a"}).outcome == DENY


def test_default_deny_unlisted_tool():
    assert POLICY.evaluate(P, "shell", {}).outcome == DENY


def test_allowed_path():
    assert POLICY.evaluate(P, "read_file", {"path": "docs/a.md"}).outcome == ALLOW


@pytest.mark.parametrize("path", ["../.env", "docs/../secret", "docs/.env", "src/x.py"])
def test_blocked_paths(path):
    assert POLICY.evaluate(P, "read_file", {"path": path}).outcome == DENY


def test_missing_required_arg():
    assert POLICY.evaluate(P, "read_file", {}).outcome == DENY


def test_approval_required():
    assert POLICY.evaluate(P, "send_email", {"to": "a@example.com"}).outcome == NEEDS_APPROVAL


def test_gateway_refuses_without_approver(log):
    gw = Gateway(POLICY, TOOLS, log, TOKENS)
    with pytest.raises(ToolCallBlocked):
        gw.call(tok(), "send_email", {"to": "a@example.com"})


def test_gateway_executes_when_approved(log):
    gw = Gateway(POLICY, TOOLS, log, TOKENS, approver=lambda *a: True)
    assert gw.call(tok(), "send_email", {"to": "a@example.com"}) == "sent a@example.com"


def test_external_recipient_denied_even_if_approver_says_yes(log):
    gw = Gateway(POLICY, TOOLS, log, TOKENS, approver=lambda *a: True)
    with pytest.raises(ToolCallBlocked):
        gw.call(tok(), "send_email", {"to": "x@evil.test"})


def test_allowed_but_unregistered_tool_blocked(log):
    gw = Gateway(POLICY, {}, log, TOKENS)
    with pytest.raises(ToolCallBlocked):
        gw.call(tok(), "read_file", {"path": "docs/a"})


def test_audit_chain_detects_tampering(log):
    gw = Gateway(POLICY, TOOLS, log, TOKENS)
    gw.call(tok(), "read_file", {"path": "docs/a"})
    with pytest.raises(ToolCallBlocked):
        gw.call(tok(), "read_file", {"path": "../.env"})
    assert verify(log.path)[0]

    lines = log.path.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["outcome"] = "allow"
    lines[1] = json.dumps(entry, sort_keys=True)
    log.path.write_text("\n".join(lines) + "\n")
    ok, msg = verify(log.path)
    assert not ok and "line 2" in msg


def test_audit_detects_deleted_entry(log):
    gw = Gateway(POLICY, TOOLS, log, TOKENS)
    for p in ["docs/a", "docs/b", "docs/c"]:
        gw.call(tok(), "read_file", {"path": p})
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


# --- regression tests for hardening changes ---------------------------------

import pytest as _pytest  # noqa: E402
from agentgate import AuditLogError, PolicyError, verify as _verify  # noqa: E402


@_pytest.mark.parametrize("bad", [
    {"roles": {"a": [{"tool": "send_email", "require_approvak": True}]}},   # typo
    {"roles": {"a": [{"tool": "send_email", "require_approval": "false"}]}},  # string, not bool
    {"roles": {"a": [{"tool": "x", "deny_args": {"p": ["(unclosed"]}}]}},   # bad regex
    {"roles": {"a": [{"tool": "x"}, {"tool": "x"}]}},                       # duplicate tool
    {"roles": {"a": [{"tool": "x", "allow_args": {"p": "docs/*"}}]}},       # not a list
    {"roles": {"a": [{"tool": ""}]}},                                        # empty tool name
    {"roles": {"a": []}, "rolez": {}},                                       # unknown top-level key
    {"roles": {"a": [{"tool": "x", "allow_args": {"p": ["t/{tennant}/*"]}}]}},  # typo'd placeholder
    {"roles": {"a": [{"tool": "x", "deny_args": {"p": ["{tenant}"]}}]}},     # placeholder in a regex
])
def test_malformed_policy_is_rejected(bad):
    with pytest.raises(PolicyError):
        Policy.from_dict(bad)


def test_valid_policy_still_loads():
    p = Policy.from_dict({"roles": {"a": [{"tool": "x", "require_approval": True}]}})
    assert p.evaluate(principal(role="a"), "x", {}).outcome == NEEDS_APPROVAL


def test_invalid_arguments_denied_before_approval(log):
    asked = []
    gw = Gateway(POLICY, TOOLS, log, TOKENS, approver=lambda *a: asked.append(a) or True)
    with pytest.raises(ToolCallBlocked, match="invalid arguments"):
        gw.call(tok(), "send_email", {"to": "a@example.com", "bogus": 1})
    assert asked == []


def test_unregistered_tool_denied_without_asking_approver(log):
    asked = []
    policy = Policy.from_dict({"roles": {"a": [{"tool": "x", "require_approval": True}]}})
    gw = Gateway(policy, {}, log, TOKENS, approver=lambda *a: asked.append(a) or True)
    with pytest.raises(ToolCallBlocked, match="not registered"):
        gw.call(tok(role="a"), "x", {})
    assert asked == []


def test_approver_crash_fails_closed_and_is_audited(log):
    def boom(*a):
        raise RuntimeError("no terminal")
    gw = Gateway(POLICY, TOOLS, log, TOKENS, approver=boom)
    with pytest.raises(ToolCallBlocked, match="approval unavailable"):
        gw.call(tok(), "send_email", {"to": "a@example.com"})
    entries = [json.loads(l) for l in log.path.read_text().splitlines()]
    assert entries[-1]["outcome"] == "deny"


def test_tool_crash_is_recorded_as_error(log):
    def broken(path):
        raise OSError("disk gone")
    gw = Gateway(POLICY, {"read_file": broken}, log, TOKENS)
    with pytest.raises(OSError):
        gw.call(tok(), "read_file", {"path": "docs/a"})
    entries = [json.loads(l) for l in log.path.read_text().splitlines()]
    assert entries[-1]["outcome"] == "error"


def test_tail_truncation_detected_with_expected_head(tmp_path):
    p = tmp_path / "t.jsonl"
    log = AuditLog(p)
    for i in range(3):
        log.record(i=i)
    head = log.head
    lines = p.read_text().splitlines()
    p.write_text("\n".join(lines[:2]) + "\n")
    assert _verify(p)[0]                      # chain alone cannot see it
    ok, msg = _verify(p, expected_head=head)  # external head can
    assert not ok and "truncated" in msg


def test_audit_log_refuses_to_resume_broken_chain(tmp_path):
    p = tmp_path / "r.jsonl"
    log = AuditLog(p)
    log.record(x=1)
    log.record(x=2)
    lines = p.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["x"] = 99
    lines[0] = json.dumps(entry, sort_keys=True)
    p.write_text("\n".join(lines) + "\n")
    with pytest.raises(AuditLogError):
        AuditLog(p)
