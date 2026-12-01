"""Policy engine: decides whether a role may call a tool with given arguments.

Default-deny. A rule allows a tool for a role, optionally constrained by
argument patterns, and may require human approval.

Policies are validated when loaded. Unknown keys, malformed values and
invalid regexes raise `PolicyError` instead of being silently ignored, so a
typo such as `require_approvak` cannot quietly remove an approval gate.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ALLOW = "allow"
DENY = "deny"
NEEDS_APPROVAL = "needs_approval"

_RULE_KEYS = {"tool", "allow_args", "deny_args", "require_approval"}
_TOP_KEYS = {"roles"}


class PolicyError(ValueError):
    """Raised when a policy file is malformed."""


@dataclass
class Decision:
    outcome: str
    reason: str


@dataclass
class ToolRule:
    tool: str
    # arg name -> list of glob patterns the value must match (any)
    allow_args: dict[str, list[str]] = field(default_factory=dict)
    # arg name -> list of regexes the value must NOT match
    deny_args: dict[str, list[str]] = field(default_factory=dict)
    require_approval: bool = False


def _parse_arg_map(role: str, tool: str, key: str, value: Any) -> dict[str, list[str]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{role}/{tool}: '{key}' must be a mapping of argument name to patterns")
    out: dict[str, list[str]] = {}
    for arg, patterns in value.items():
        if isinstance(patterns, str) or not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
            raise PolicyError(f"{role}/{tool}: '{key}.{arg}' must be a list of strings")
        out[str(arg)] = list(patterns)
    return out


def _parse_rule(role: str, raw: Any) -> ToolRule:
    if not isinstance(raw, dict):
        raise PolicyError(f"role '{role}': each rule must be a mapping")
    unknown = set(raw) - _RULE_KEYS
    if unknown:
        raise PolicyError(f"role '{role}': unknown rule key(s) {sorted(unknown)}")
    tool = raw.get("tool")
    if not isinstance(tool, str) or not tool:
        raise PolicyError(f"role '{role}': every rule needs a non-empty 'tool' name")
    require_approval = raw.get("require_approval", False)
    if not isinstance(require_approval, bool):
        raise PolicyError(f"role '{role}'/{tool}: 'require_approval' must be true or false")
    deny_args = _parse_arg_map(role, tool, "deny_args", raw.get("deny_args"))
    for arg, patterns in deny_args.items():
        for pat in patterns:
            try:
                re.compile(pat)
            except re.error as exc:
                raise PolicyError(f"{role}/{tool}: invalid deny regex {pat!r} for '{arg}': {exc}") from exc
    return ToolRule(
        tool=tool,
        allow_args=_parse_arg_map(role, tool, "allow_args", raw.get("allow_args")),
        deny_args=deny_args,
        require_approval=require_approval,
    )


@dataclass
class Policy:
    roles: dict[str, list[ToolRule]]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        if not isinstance(data, dict):
            raise PolicyError("policy must be a mapping with a 'roles' key")
        unknown = set(data) - _TOP_KEYS
        if unknown:
            raise PolicyError(f"unknown top-level key(s) {sorted(unknown)}")
        raw_roles = data.get("roles") or {}
        if not isinstance(raw_roles, dict):
            raise PolicyError("'roles' must be a mapping of role name to rule list")

        roles: dict[str, list[ToolRule]] = {}
        for role, rules in raw_roles.items():
            if rules is None:
                rules = []
            if not isinstance(rules, list):
                raise PolicyError(f"role '{role}': rules must be a list")
            parsed = [_parse_rule(str(role), r) for r in rules]
            seen: set[str] = set()
            for rule in parsed:
                if rule.tool in seen:
                    raise PolicyError(f"role '{role}': duplicate rule for tool '{rule.tool}'")
                seen.add(rule.tool)
            roles[str(role)] = parsed
        return cls(roles=roles)

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh) or {})

    def evaluate(self, role: str, tool: str, args: dict[str, Any]) -> Decision:
        rules = self.roles.get(role)
        if rules is None:
            return Decision(DENY, f"unknown role '{role}'")
        rule = next((r for r in rules if r.tool == tool), None)
        if rule is None:
            return Decision(DENY, f"tool '{tool}' not permitted for role '{role}'")

        for name, patterns in rule.deny_args.items():
            value = str(args.get(name, ""))
            for pat in patterns:
                if re.search(pat, value, flags=re.IGNORECASE):
                    return Decision(DENY, f"argument '{name}' matches denied pattern")

        for name, patterns in rule.allow_args.items():
            if name not in args:
                return Decision(DENY, f"required argument '{name}' missing")
            value = str(args[name])
            if not any(fnmatch.fnmatchcase(value, p) for p in patterns):
                return Decision(DENY, f"argument '{name}' outside allowed scope")

        if rule.require_approval:
            return Decision(NEEDS_APPROVAL, f"tool '{tool}' requires human approval")
        return Decision(ALLOW, "permitted by policy")
