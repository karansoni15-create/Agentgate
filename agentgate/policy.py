"""Policy engine: decides whether a role may call a tool with given arguments.

Default-deny. A rule allows a tool for a role, optionally constrained by
argument patterns, and may require human approval.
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


@dataclass
class Policy:
    roles: dict[str, list[ToolRule]]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        roles: dict[str, list[ToolRule]] = {}
        for role, rules in (data.get("roles") or {}).items():
            roles[role] = [
                ToolRule(
                    tool=r["tool"],
                    allow_args=r.get("allow_args", {}) or {},
                    deny_args=r.get("deny_args", {}) or {},
                    require_approval=bool(r.get("require_approval", False)),
                )
                for r in (rules or [])
            ]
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
