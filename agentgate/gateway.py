"""Gateway that sits between an agent and its tools.

Every tool call carries a signed caller token. The token is verified first,
and the role and tenant used for the decision are taken from it, so a caller
cannot name its own role or act for another tenant by changing an argument.
Transport-agnostic: an MCP server or function-calling loop can route calls
through `Gateway.call`.

Order of checks: authenticate -> policy -> tool registered -> arguments fit
the tool's signature -> resource belongs to the caller's tenant -> human
approval (only if still needed) -> execution. Every path, including
authentication failures, ownership refusals, approver failures and tool
crashes, leaves an audit entry.

Ownership is checked separately from the policy because an opaque identifier
such as `rec-0007` carries no tenant inside it: the policy can constrain the
shape of an argument, but only the data layer knows who owns the row. That is
the IDOR check, and it fails closed.
"""
from __future__ import annotations

import inspect
from typing import Any, Callable

from .audit import AuditLog
from .identity import AuthError, Principal, TokenService
from .policy import ALLOW, DENY, NEEDS_APPROVAL, Policy

Tool = Callable[..., Any]
Approver = Callable[[Principal, str, dict[str, Any]], bool]
# (tool, args) -> owning tenant id, or None when the call targets no
# tenant-owned resource. Raise LookupError if the resource does not exist.
OwnerResolver = Callable[[str, dict[str, Any]], str | None]


def deny_all_approver(principal: Principal, tool: str, args: dict[str, Any]) -> bool:
    """Safe default: with no human available, high-risk calls are refused."""
    return False


def console_approver(principal: Principal, tool: str, args: dict[str, Any]) -> bool:
    answer = input(
        f"[AgentGate] Approve {principal.sub} ({principal.role} @ {principal.tenant}) "
        f"-> {tool}({args})? [y/N] "
    )
    return answer.strip().lower() == "y"


class ToolCallBlocked(Exception):
    pass


def _signature_problem(fn: Tool, args: dict[str, Any]) -> str | None:
    """Return a reason if `args` cannot be bound to `fn`'s signature, else None.

    A tool declaring `**kwargs` binds any keyword at all, so a successful bind
    is not evidence that an argument was expected, and only the arguments a
    policy rule names are scoped. Arguments matching no declared parameter are
    therefore refused outright, rather than passed through (the tool decides
    what the policy would not) or quietly dropped (the audit log would record
    a call that is not the one the gateway made).
    """
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return None  # signature unavailable (some builtins); let execution decide
    declared = {
        name for name, param in sig.parameters.items()
        if param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }
    undeclared = sorted(set(args) - declared)
    if undeclared:
        return f"invalid arguments: {undeclared} not declared by the tool"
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
        tokens: TokenService,
        approver: Approver = deny_all_approver,
        resource_owner: OwnerResolver | None = None,
    ):
        self.policy = policy
        self.tools = tools
        self.audit = audit
        self.tokens = tokens
        self.approver = approver
        self.resource_owner = resource_owner

    def _record(self, principal: Principal | None, tool: str, args: dict[str, Any],
                outcome: str, reason: str) -> None:
        """Audit one decision. The token itself is never written to the log."""
        self.audit.record(
            sub=principal.sub if principal else None,
            tenant=principal.tenant if principal else None,
            role=principal.role if principal else None,
            jti=principal.jti if principal else None,
            tool=tool,
            args=args,
            outcome=outcome,
            reason=reason,
        )

    def _ownership_problem(self, principal: Principal, tool: str, args: dict[str, Any]) -> str | None:
        if self.resource_owner is None:
            return None
        try:
            owner = self.resource_owner(tool, args)
        except LookupError:
            # Report the same way whether the row is absent or owned by someone
            # else, so the refusal is not an existence oracle for other tenants.
            return "resource not available to this tenant"
        except Exception as exc:  # fail closed: an unusable resolver is a refusal
            return f"ownership check unavailable ({type(exc).__name__})"
        if owner is None:
            return None
        if owner != principal.tenant:
            return "resource not available to this tenant"
        return None

    def call(self, token: str, tool: str, args: dict[str, Any] | None = None) -> Any:
        args = dict(args or {})

        try:
            principal = self.tokens.verify(token)
        except AuthError as exc:
            self._record(None, tool, args, DENY, f"authentication failed: {exc}")
            raise ToolCallBlocked(f"authentication failed: {exc}") from exc

        decision = self.policy.evaluate(principal, tool, args)
        outcome, reason = decision.outcome, decision.reason

        if outcome in (ALLOW, NEEDS_APPROVAL):
            if tool not in self.tools:
                outcome, reason = DENY, f"tool '{tool}' not registered"
            else:
                problem = _signature_problem(self.tools[tool], args)
                if problem:
                    outcome, reason = DENY, problem
                else:
                    problem = self._ownership_problem(principal, tool, args)
                    if problem:
                        outcome, reason = DENY, problem

        if outcome == NEEDS_APPROVAL:
            try:
                approved = bool(self.approver(principal, tool, args))
                outcome = ALLOW if approved else DENY
                reason = "approved by human" if approved else "approval refused"
            except Exception as exc:  # fail closed: an unavailable approver is a refusal
                outcome = DENY
                reason = f"approval unavailable ({type(exc).__name__})"

        self._record(principal, tool, args, outcome, reason)

        if outcome != ALLOW:
            raise ToolCallBlocked(reason)

        try:
            return self.tools[tool](**args)
        except Exception as exc:
            self._record(principal, tool, args, "error", f"tool raised {type(exc).__name__}")
            raise
