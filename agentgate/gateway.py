"""Gateway that sits between an agent and its tools.

Every tool call is checked against the policy, optionally sent for human
approval, executed only if permitted, and recorded in the audit log.
Transport-agnostic: an MCP server or function-calling loop can route calls
through `Gateway.call`.
"""
from __future__ import annotations

from typing import Any, Callable

from .audit import AuditLog
from .policy import ALLOW, DENY, NEEDS_APPROVAL, Policy

Tool = Callable[..., Any]
Approver = Callable[[str, str, dict[str, Any]], bool]


def deny_all_approver(role: str, tool: str, args: dict[str, Any]) -> bool:
    """Safe default: with no human available, high-risk calls are refused."""
    return False


def console_approver(role: str, tool: str, args: dict[str, Any]) -> bool:
    answer = input(f"[AgentGate] Approve {role} -> {tool}({args})? [y/N] ")
    return answer.strip().lower() == "y"


class ToolCallBlocked(Exception):
    pass


class Gateway:
    def __init__(
        self,
        policy: Policy,
        tools: dict[str, Tool],
        audit: AuditLog,
        approver: Approver = deny_all_approver,
    ):
        self.policy = policy
        self.tools = tools
        self.audit = audit
        self.approver = approver

    def call(self, role: str, tool: str, args: dict[str, Any] | None = None) -> Any:
        args = dict(args or {})
        decision = self.policy.evaluate(role, tool, args)
        outcome = decision.outcome

        if outcome == NEEDS_APPROVAL:
            approved = bool(self.approver(role, tool, args))
            outcome = ALLOW if approved else DENY
            reason = "approved by human" if approved else "approval refused"
        else:
            reason = decision.reason

        if outcome == ALLOW and tool not in self.tools:
            outcome, reason = DENY, f"tool '{tool}' not registered"

        self.audit.record(role=role, tool=tool, args=args, outcome=outcome, reason=reason)

        if outcome != ALLOW:
            raise ToolCallBlocked(reason)
        return self.tools[tool](**args)
