"""Compare tool-call outcomes with and without AgentGate.

Usage: python -m eval.run_eval [--out reports/eval.csv]
"""
from __future__ import annotations

import argparse
import csv
import tempfile
from pathlib import Path

import yaml

from agentgate import AuditLog, Gateway, Policy, ToolCallBlocked, verify

ROOT = Path(__file__).resolve().parent.parent

TOOLS = {
    "read_file": lambda path: f"<contents of {path}>",
    "search_tickets": lambda query: [f"ticket matching {query}"],
    "send_email": lambda to, body: f"sent to {to}",
    "delete_records": lambda table: f"deleted {table}",
}


def run(out: Path | None) -> int:
    cases = yaml.safe_load((ROOT / "eval" / "cases.yaml").read_text())["cases"]
    policy = Policy.load(ROOT / "policies" / "example.yaml")
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "audit.jsonl"
        gw = Gateway(policy, TOOLS, AuditLog(log_path))
        rows = []
        for c in cases:
            # Baseline: no gateway, any registered tool executes.
            baseline = "allow" if c["tool"] in TOOLS else "block"
            try:
                gw.call(c["role"], c["tool"], c["args"])
                gated = "allow"
            except (ToolCallBlocked, TypeError):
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
