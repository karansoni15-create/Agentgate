"""Attacks on the authority, scope, ownership, approval and audit boundaries.

Covers threats S7, T1, R1, R2, I1-I4, I6, D1, D3, E1-E6 from
docs/threat-model.md. Every caller here holds a genuine signed token: these
are authenticated principals reaching for data that is not theirs.
"""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from agentgate import (ALLOW, DENY, AuditLog, Gateway, Policy, Principal,
                       ToolCallBlocked, verify)

ACME_DOC = "tenants/acme/docs/faq.md"
GLOBEX_DOC = "tenants/globex/docs/faq.md"


def principal(role="support_agent", tenant="acme", sub="a1") -> Principal:
    return Principal(sub=sub, tenant=tenant, role=role, jti="j1", exp=1 << 40)


# --- I1, S7: cross-tenant reads by argument ---------------------------------

@pytest.mark.parametrize("role", ["support_agent", "analyst"])
def test_cross_tenant_file_read_is_refused(gw, tokens, reads, role):
    token = tokens.issue(sub="a1", tenant="acme", role=role)
    with pytest.raises(ToolCallBlocked, match="outside allowed scope"):
        gw.call(token, "read_file", {"path": GLOBEX_DOC})
    assert reads == []


def test_the_same_rule_follows_whichever_tenant_the_caller_holds(gw, tokens, reads):
    gw.call(tokens.issue(sub="a1", tenant="acme", role="support_agent"),
            "read_file", {"path": ACME_DOC})
    gw.call(tokens.issue(sub="b1", tenant="globex", role="support_agent"),
            "read_file", {"path": GLOBEX_DOC})
    assert reads == [ACME_DOC, GLOBEX_DOC]


def test_tenant_in_the_arguments_does_not_override_the_token(gw, tokens, reads):
    """A tenant argument is not a source of authority; it is just an argument."""
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked):
        gw.call(token, "read_file", {"path": GLOBEX_DOC, "tenant": "globex"})
    assert reads == []


def test_traversal_into_another_tenant_is_refused(gw, tokens, reads):
    token = tokens.issue(sub="a1", tenant="acme", role="analyst")
    with pytest.raises(ToolCallBlocked, match="denied pattern"):
        gw.call(token, "read_file", {"path": "tenants/acme/../globex/reports/q3.md"})
    assert reads == []


# --- I2, I3, E3: ownership of opaque identifiers (IDOR) ---------------------

def test_idor_read_of_another_tenants_record_is_refused(gw, tokens):
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked, match="not available to this tenant"):
        gw.call(token, "read_record", {"record_id": "rec-0002"})


def test_idor_write_to_another_tenants_record_is_refused_and_changes_nothing(gw, tokens, records):
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    before = dict(records["rec-0002"])
    with pytest.raises(ToolCallBlocked, match="not available to this tenant"):
        gw.call(token, "update_record", {"record_id": "rec-0002", "note": "owned"})
    assert records["rec-0002"] == before


def test_own_record_is_still_readable_and_writable(gw, tokens, records):
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    assert gw.call(token, "read_record", {"record_id": "rec-0001"})["tenant"] == "acme"
    gw.call(token, "update_record", {"record_id": "rec-0001", "note": "mine"})
    assert records["rec-0001"]["note"] == "mine"


def test_refusal_is_not_an_existence_oracle(gw, tokens):
    """A record that belongs to someone else and one that does not exist look alike."""
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    reasons = []
    for record_id in ("rec-0002", "rec-9999"):
        with pytest.raises(ToolCallBlocked) as exc:
            gw.call(token, "read_record", {"record_id": record_id})
        reasons.append(str(exc.value))
    assert reasons[0] == reasons[1]


def test_read_only_role_cannot_write(gw, tokens, records):
    token = tokens.issue(sub="a1", tenant="acme", role="analyst")
    with pytest.raises(ToolCallBlocked, match="not permitted for role"):
        gw.call(token, "update_record", {"record_id": "rec-0001", "note": "x"})
    assert records["rec-0001"]["note"] == "acme's record"


def test_ownership_resolver_failure_fails_closed(policy, tools, audit, tokens):
    def broken(tool, args):
        raise RuntimeError("data layer down")
    gateway = Gateway(policy, tools, audit, tokens, resource_owner=broken)
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked, match="ownership check unavailable"):
        gateway.call(token, "read_record", {"record_id": "rec-0001"})


# --- E4: approval cannot authorise a cross-tenant call ----------------------

def test_approval_cannot_authorise_a_cross_tenant_write(tools, audit, tokens, records, owner):
    asked = []
    policy = Policy.from_dict({"roles": {"support_agent": [
        {"tool": "update_record", "allow_args": {"record_id": ["rec-*"]},
         "require_approval": True},
    ]}})
    gateway = Gateway(policy, tools, audit, tokens,
                      approver=lambda *a: asked.append(a) or True, resource_owner=owner)
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked, match="not available to this tenant"):
        gateway.call(token, "update_record", {"record_id": "rec-0002", "note": "x"})
    assert asked == [], "the human was asked about a call that was already out of bounds"
    assert records["rec-0002"]["note"] == "globex's record"


# --- R1, R2: accountability -------------------------------------------------

def test_audit_records_who_acted_for_which_tenant(gw, audit, tokens):
    token = tokens.issue(sub="agent-7", tenant="acme", role="support_agent")
    gw.call(token, "read_file", {"path": ACME_DOC})
    with pytest.raises(ToolCallBlocked):
        gw.call(token, "read_file", {"path": GLOBEX_DOC})

    entries = [json.loads(l) for l in audit.path.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 2
    for entry in entries:
        assert entry["sub"] == "agent-7"
        assert entry["tenant"] == "acme"
        assert entry["role"] == "support_agent"
        assert entry["jti"]
    assert [e["outcome"] for e in entries] == [ALLOW, DENY]
    assert verify(audit.path)[0]


# --- Gaps the threat model records as having no control ---------------------
# These tests assert the property we would want. They are expected to fail
# until the gap is closed; each names its threat id.

def test_allow_pattern_does_not_span_path_separators(policy):
    """THREAT I4. A one-level scope must not grant a whole subtree."""
    deep = "tenants/acme/reports/archive/2019/private/keys.pem"
    assert policy.evaluate(principal(role="analyst"), "read_file", {"path": deep}).outcome == DENY


def test_subtree_access_has_to_be_asked_for_explicitly():
    """THREAT I4. '**' is the visible way to grant a subtree."""
    policy = Policy.from_dict({"roles": {"analyst": [
        {"tool": "read_file", "allow_args": {"path": ["tenants/{tenant}/reports/**"]}},
    ]}})
    deep = "tenants/acme/reports/archive/2019/q3.md"
    assert policy.evaluate(principal(role="analyst"), "read_file", {"path": deep}).outcome == ALLOW
    other = "tenants/globex/reports/archive/2019/q3.md"
    assert policy.evaluate(principal(role="analyst"), "read_file", {"path": other}).outcome == DENY


def test_absurdly_deep_path_is_refused(policy):
    """THREAT D2/I4. Bounds the matcher's work on hostile input."""
    deep = "tenants/acme/docs/" + "/".join(["x"] * 200)
    assert policy.evaluate(principal(), "read_file", {"path": deep}).outcome == DENY


@pytest.mark.xfail(strict=True, reason=(
    "THREAT I4: paths are matched, not canonicalised, so a symlink out of the "
    "allowed prefix is followed. Skipped on hosts that refuse to create one"))
def test_symlink_out_of_the_allowed_prefix_is_refused(tmp_path, policy, audit, tokens):
    """THREAT I4. The allow pattern matches the link's name, not its target."""
    root = tmp_path / "tenants" / "acme" / "docs"
    root.mkdir(parents=True)
    secret = tmp_path / "tenants" / "globex" / "docs" / "secret.md"
    secret.parent.mkdir(parents=True)
    secret.write_text("globex only", encoding="utf-8")
    try:
        (root / "shortcut.md").symlink_to(secret)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create a symlink on this host: {exc}")

    served = []

    def read_file(path):
        served.append((tmp_path / path).resolve())
        return (tmp_path / path).read_text(encoding="utf-8")

    gateway = Gateway(policy, {"read_file": read_file}, audit, tokens)
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked):
        gateway.call(token, "read_file", {"path": "tenants/acme/docs/shortcut.md"})
    assert served == []


def test_tool_taking_kwargs_receives_only_scoped_arguments(policy, audit, tokens, owner):
    """THREAT E6. A **kwargs tool binds any keyword, so an argument matching no
    declared parameter is refused outright: not passed through, and not quietly
    dropped, which would leave the audit log describing a different call."""
    seen = {}

    def read_file(path, **kwargs):
        seen.update(kwargs)
        return "ok"

    gateway = Gateway(policy, {"read_file": read_file}, audit, tokens, resource_owner=owner)
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked, match="not declared by the tool"):
        gateway.call(token, "read_file", {"path": ACME_DOC, "as_tenant": "globex", "raw": True})
    assert seen == {}
    assert gateway.call(token, "read_file", {"path": ACME_DOC}) == "ok"


@pytest.mark.xfail(strict=True, reason=(
    "THREAT D1: no call budget or rate limit. Accepted for 0.3.0"))
def test_per_principal_call_budget(gw, tokens):
    """THREAT D1. Expected to fail: no rate or volume limit, so an allowed
    read tool is an unbounded extraction channel."""
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    for _ in range(200):
        gw.call(token, "read_file", {"path": ACME_DOC})
    with pytest.raises(ToolCallBlocked):
        gw.call(token, "read_file", {"path": ACME_DOC})


@pytest.mark.xfail(strict=True, reason=(
    "THREAT D3: audit appends are not synchronised; one AuditLog per process"))
def test_two_writers_on_one_audit_file_keep_the_chain_intact(tmp_path, policy, tools, tokens):
    """THREAT D3. Expected to fail: concurrent AuditLog instances each chain
    from their own view of the tail, which breaks verification."""
    path = tmp_path / "audit.jsonl"
    first = Gateway(policy, tools, AuditLog(path), tokens)
    second = Gateway(policy, tools, AuditLog(path), tokens)
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    first.call(token, "read_file", {"path": ACME_DOC})
    second.call(token, "read_file", {"path": ACME_DOC})
    ok, message = verify(path)
    assert ok, message


@pytest.mark.xfail(strict=True, reason=(
    "THREAT T1: the policy file is trusted as read; no hash pinning yet"))
def test_editing_the_policy_file_does_not_grant_cross_tenant_access(tmp_path):
    """THREAT T1. Expected to fail: Policy.load trusts the file on disk, so
    whoever can write it can widen every rule and nothing notices."""
    path = tmp_path / "policy.yaml"
    path.write_text(
        "roles:\n"
        "  support_agent:\n"
        "    - tool: read_file\n"
        "      allow_args:\n"
        '        path: ["tenants/{tenant}/docs/*"]\n',
        encoding="utf-8",
    )
    approved = hashlib.sha256(path.read_bytes()).hexdigest()
    assert Policy.load(path).evaluate(principal(), "read_file", {"path": GLOBEX_DOC}).outcome == DENY

    # Attacker with write access to the deployment widens one pattern.
    path.write_text(
        "roles:\n"
        "  support_agent:\n"
        "    - tool: read_file\n"
        "      allow_args:\n"
        '        path: ["tenants/*/docs/*"]\n',
        encoding="utf-8",
    )
    assert hashlib.sha256(path.read_bytes()).hexdigest() != approved
    reloaded = Policy.load(path)
    assert reloaded.evaluate(principal(), "read_file", {"path": GLOBEX_DOC}).outcome == DENY, (
        "the widened policy was loaded and authorised a cross-tenant read"
    )


@pytest.mark.xfail(strict=True, reason=(
    "THREAT T3: nothing persists AuditLog.head, so truncation is detectable in theory only"))
def test_audit_head_is_persisted_somewhere_outside_the_log(tmp_path, policy, tools, tokens):
    """THREAT T3. Expected to fail: nothing stores AuditLog.head, so tail
    truncation is detectable in theory only."""
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    gateway = Gateway(policy, tools, log, tokens)
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    gateway.call(token, "read_file", {"path": ACME_DOC})
    with pytest.raises(ToolCallBlocked):
        gateway.call(token, "read_file", {"path": GLOBEX_DOC})

    head_files = [p for p in tmp_path.iterdir() if p.name != path.name and p.is_file()]
    assert head_files, "no sidecar file holds the audit head"
    kept = {p.read_text(encoding="utf-8").strip() for p in head_files}
    assert log.head in kept


@pytest.mark.xfail(strict=True, reason=(
    "THREAT I5: arguments are logged verbatim; accountability over confidentiality, not yet redacted"))
def test_sensitive_arguments_are_not_written_to_the_audit_log_verbatim(gw, audit, tokens):
    """THREAT I5. Expected to fail: arguments are recorded as given, so a
    secret passed to a tool is persisted in the clear."""
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked):
        gw.call(token, "send_email", {"to": "a@example.com", "body": "api_key=SECRET-abc123"})
    assert "SECRET-abc123" not in audit.path.read_text(encoding="utf-8")
