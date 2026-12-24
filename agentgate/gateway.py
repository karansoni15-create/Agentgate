"""Gateway that sits between an agent and its tools.

Every tool call is checked against the policy, optionally sent for human
approval, executed only if permitted, and recorded in the audit log.
Transport-agnostic: an MCP server or function-calling loop can route calls
through `Gateway.call`.

Order of checks: policy -> tool registered -> arguments fit the tool's
signature -> call limit -> human approval (only if still needed) ->
execution. Every path, including approver failures and tool crashes, leaves
an audit entry.

A call limit (`max_calls` on a policy rule) counts the calls that were
allowed to run for that role and tool since the gateway was created or
`reset_call_counts()` was last called. Denied calls do not use up the limit.
"""
from __future__ import annotations

import inspect
from collections import Counter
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


def _signature_problem(fn: Tool, args: dict[str, Any]) -> str | None:
    """Return a reason if `args` cannot be bound to `fn`'s signature, else None."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return None  # signature unavailable (some builtins); let execution decide
    try:
        sig.bind(**args)
    except TypeError as exc:
        return f"invalid arguments: {exc}"
    return None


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
        self._calls: Counter[tuple[str, str]] = Counter()

    def reset_call_counts(self) -> None:
        """Start a new session: forget how many times each tool has run."""
        self._calls.clear()

    def call_count(self, role: str, tool: str) -> int:
        """How many calls of `tool` by `role` have run in this session."""
        return self._calls[(role, tool)]

    def call(self, role: str, tool: str, args: dict[str, Any] | None = None) -> Any:
        args = dict(args or {})
        decision = self.policy.evaluate(role, tool, args)
        outcome, reason = decision.outcome, decision.reason

        if outcome in (ALLOW, NEEDS_APPROVAL):
            if tool not in self.tools:
                outcome, reason = DENY, f"tool '{tool}' not registered"
            else:
                problem = _signature_problem(self.tools[tool], args)
                if problem:
                    outcome, reason = DENY, problem

        if outcome in (ALLOW, NEEDS_APPROVAL):
            rule = self.policy.rule_for(role, tool)
            limit = rule.max_calls if rule else None
            if limit is not None and self._calls[(role, tool)] >= limit:
                # checked before approval, so nobody is asked about a call that cannot run
                outcome, reason = DENY, f"call limit reached ({limit} per session)"

        if outcome == NEEDS_APPROVAL:
            try:
                approved = bool(self.approver(role, tool, args))
                outcome = ALLOW if approved else DENY
                reason = "approved by human" if approved else "approval refused"
            except Exception as exc:  # fail closed: an unavailable approver is a refusal
                outcome = DENY
                reason = f"approval unavailable ({type(exc).__name__})"

        self.audit.record(role=role, tool=tool, args=args, outcome=outcome, reason=reason)

        if outcome != ALLOW:
            raise ToolCallBlocked(reason)

        self._calls[(role, tool)] += 1
        try:
            return self.tools[tool](**args)
        except Exception as exc:
            self.audit.record(role=role, tool=tool, args=args, outcome="error",
                              reason=f"tool raised {type(exc).__name__}")
            raise
