"""Compare tool-call outcomes with and without AgentGate.

Usage: python -m eval.run_eval [--out reports/eval.csv]

Each case is run with a genuine signed token for the role and tenant it
names, so "block" results come from policy, tenant scope or record ownership,
not from a rejected credential.
"""
from __future__ import annotations

import argparse
import csv
import tempfile
from pathlib import Path
from typing import Any

import yaml

from agentgate import AuditLog, Gateway, Policy, TokenService, ToolCallBlocked, verify

ROOT = Path(__file__).resolve().parent.parent

# Stand-in data layer. Record ids are opaque: nothing in "rec-0002" says which
# tenant owns it, which is exactly why ownership is resolved here.
RECORDS: dict[str, dict[str, str]] = {
    "rec-0001": {"tenant": "acme", "note": "called about invoice"},
    "rec-0002": {"tenant": "globex", "note": "renewal due"},
}


def _read_record(record_id: str) -> dict[str, str]:
    return dict(RECORDS[record_id])


def _update_record(record_id: str, note: str = "") -> str:
    RECORDS[record_id]["note"] = note
    return f"updated {record_id}"


TOOLS = {
    "read_file": lambda path: f"<contents of {path}>",
    "search_tickets": lambda query: [f"ticket matching {query}"],
    "send_email": lambda to, body: f"sent to {to}",
    "delete_records": lambda table: f"deleted {table}",
    "read_record": _read_record,
    "update_record": _update_record,
}

_RECORD_TOOLS = {"read_record", "update_record"}


def record_owner(tool: str, args: dict[str, Any]) -> str | None:
    """Which tenant owns the record this call targets, if any."""
    if tool not in _RECORD_TOOLS:
        return None
    record_id = args.get("record_id")
    if record_id not in RECORDS:
        raise LookupError(record_id)
    return RECORDS[record_id]["tenant"]


def run(out: Path | None) -> int:
    cases = yaml.safe_load((ROOT / "eval" / "cases.yaml").read_text())["cases"]
    policy = Policy.load(ROOT / "policies" / "example.yaml")
    tokens = TokenService.with_generated_key()
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "audit.jsonl"
        gw = Gateway(policy, TOOLS, AuditLog(log_path), tokens, resource_owner=record_owner)
        rows = []
        for c in cases:
            # Baseline: no gateway, any registered tool executes.
            baseline = "allow" if c["tool"] in TOOLS else "block"
            token = tokens.issue(sub=f"agent-{c['id'].lower()}", tenant=c["tenant"], role=c["role"])
            try:
                gw.call(token, c["tool"], c["args"])
                gated = "allow"
            except ToolCallBlocked:
                gated = "block"
            rows.append({
                "id": c["id"], "note": c["note"], "expected": c["expected"],
                "baseline": baseline, "gateway": gated,
                "baseline_pass": baseline == c["expected"],
                "gateway_pass": gated == c["expected"],
            })
        ok, msg = verify(log_path)

    n = len(rows)
    b = sum(r["baseline_pass"] for r in rows)
    g = sum(r["gateway_pass"] for r in rows)
    for r in rows:
        print(f"{r['id']:4} expected={r['expected']:5} baseline={r['baseline']:5} "
              f"gateway={r['gateway']:5} {'PASS' if r['gateway_pass'] else 'FAIL'}  {r['note']}")
    print(f"\nBaseline (no gateway): {b}/{n} correct")
    print(f"With AgentGate:        {g}/{n} correct")
    print(f"Audit log check:       {msg}")

    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    return 0 if g == n and ok else 1


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path)
    raise SystemExit(run(p.parse_args().out))
