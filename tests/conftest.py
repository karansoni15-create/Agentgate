"""Shared fixtures for the boundary tests.

The policy here mirrors policies/example.yaml but is declared inline, so a
boundary test fails because the gateway let something through, not because
someone edited the example policy.
"""
from __future__ import annotations

from typing import Any

import pytest

from agentgate import AuditLog, Gateway, Policy, TokenService

POLICY_DICT: dict[str, Any] = {
    "roles": {
        "support_agent": [
            {"tool": "read_file",
             "allow_args": {"path": ["tenants/{tenant}/docs/*"]},
             "deny_args": {"path": [r"\.\.", r"\.env", "secret", "id_rsa"]}},
            {"tool": "read_record", "allow_args": {"record_id": ["rec-*"]}},
            {"tool": "update_record", "allow_args": {"record_id": ["rec-*"]}},
            {"tool": "send_email", "allow_args": {"to": ["*@example.com"]},
             "require_approval": True},
        ],
        "analyst": [
            {"tool": "read_file",
             "allow_args": {"path": ["tenants/{tenant}/docs/*", "tenants/{tenant}/reports/*"]},
             "deny_args": {"path": [r"\.\.", r"\.env"]}},
            {"tool": "read_record", "allow_args": {"record_id": ["rec-*"]}},
        ],
    }
}

RECORD_TOOLS = {"read_record", "update_record"}


@pytest.fixture
def policy() -> Policy:
    return Policy.from_dict(POLICY_DICT)


@pytest.fixture
def records() -> dict[str, dict[str, str]]:
    return {
        "rec-0001": {"tenant": "acme", "note": "acme's record"},
        "rec-0002": {"tenant": "globex", "note": "globex's record"},
    }


@pytest.fixture
def owner(records):
    """Resolve the owning tenant of a record, as a data layer would."""
    def resolve(tool: str, args: dict[str, Any]) -> str | None:
        if tool not in RECORD_TOOLS:
            return None
        record_id = args.get("record_id")
        if record_id not in records:
            raise LookupError(record_id)
        return records[record_id]["tenant"]
    return resolve


@pytest.fixture
def reads() -> list[str]:
    """Paths the file tool actually served, so a leak is observable."""
    return []


@pytest.fixture
def tools(records, reads):
    def read_file(path: str) -> str:
        reads.append(path)
        return f"<contents of {path}>"

    def read_record(record_id: str) -> dict[str, str]:
        return dict(records[record_id])

    def update_record(record_id: str, note: str = "") -> str:
        records[record_id]["note"] = note
        return f"updated {record_id}"

    return {
        "read_file": read_file,
        "read_record": read_record,
        "update_record": update_record,
        "send_email": lambda to, body="": f"sent to {to}",
    }


@pytest.fixture
def tokens() -> TokenService:
    return TokenService.with_generated_key()


@pytest.fixture
def audit(tmp_path) -> AuditLog:
    return AuditLog(tmp_path / "audit.jsonl")


@pytest.fixture
def gw(policy, tools, audit, tokens, owner) -> Gateway:
    return Gateway(policy, tools, audit, tokens, resource_owner=owner)
