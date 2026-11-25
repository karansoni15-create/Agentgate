"""Tamper-evident audit log: each JSONL entry includes the SHA-256 of the previous entry."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def record(self, **fields: Any) -> dict[str, Any]:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            **fields,
            "prev": self._last,
        }
        entry["hash"] = _digest(entry)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        self._last = entry["hash"]
        return entry


def verify(path: str | Path) -> tuple[bool, str]:
    """Return (ok, message). Detects edited, deleted or reordered entries."""
    prev = GENESIS
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("prev") != prev:
                return False, f"chain broken at line {n}"
            if _digest(entry) != entry.get("hash"):
                return False, f"hash mismatch at line {n}"
            prev = entry["hash"]
    return True, "audit log intact"
