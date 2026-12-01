"""Tamper-evident audit log: each JSONL entry includes the SHA-256 of the previous entry.

The chain detects edited, deleted and reordered entries. Deleting the *last*
entries cannot be detected from the file alone, so `verify` accepts an
`expected_head` hash that should be stored outside the file (for example in a
separate system, or printed at shutdown) and checked later.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class AuditLogError(ValueError):
    """Raised when an existing audit log fails verification."""


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def verify(path: str | Path, expected_head: str | None = None) -> tuple[bool, str]:
    """Return (ok, message). Detects edited, deleted or reordered entries.

    If `expected_head` is given, the last entry's hash must equal it, which also
    detects truncation of the end of the log.
    """
    prev = GENESIS
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, f"invalid JSON at line {n}"
            if entry.get("prev") != prev:
                return False, f"chain broken at line {n}"
            if _digest(entry) != entry.get("hash"):
                return False, f"hash mismatch at line {n}"
            prev = entry["hash"]
    if expected_head is not None and prev != expected_head:
        return False, "head hash does not match expected value (log truncated or replaced)"
    return True, "audit log intact"


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        ok, msg = verify(self.path)
        if not ok:
            # Refuse to append after a broken chain: new entries would hide the damage.
            raise AuditLogError(f"cannot resume audit log {self.path}: {msg}")
        last = GENESIS
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    @property
    def head(self) -> str:
        """Hash of the most recent entry; store it outside the log to detect truncation."""
        return self._last

    def record(self, **fields: Any) -> dict[str, Any]:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            **fields,
            "prev": self._last,
        }
        entry["hash"] = _digest(entry)
        line = json.dumps(entry, sort_keys=True) + "\n"  # serialise before opening the file
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line)
        self._last = entry["hash"]
        return entry
