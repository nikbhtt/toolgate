"""Append-only JSONL audit log with a SHA-256 hash chain.

Each line holds the decision plus `prev` (hash of the previous line) and `hash`
(hash of this line's canonical JSON without `hash`). Editing, deleting or
reordering any line breaks the chain, which `verify_audit` reports.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .gate import Decision, ToolCall

GENESIS = "0" * 64
_REDACTED = "***"


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def redact(value: Any, keys: list[str]) -> Any:
    if isinstance(value, dict):
        return {k: (_REDACTED if k.lower() in keys else redact(v, keys)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, keys) for v in value]
    return value


class AuditLog:
    def __init__(self, path: str | Path, redact_keys: list[str] | None = None):
        self.path = Path(path)
        self.redact_keys = [k.lower() for k in (redact_keys or [])]
        self._prev = GENESIS
        self._seq = 0
        if self.path.exists():
            ok, problems, last, count = _scan(self.path)
            if not ok:
                raise ValueError(f"existing audit log is broken: {problems[0]}")
            self._prev, self._seq = last, count

    def record(self, call: ToolCall, decision: Decision) -> dict[str, Any]:
        entry = {
            "seq": self._seq + 1,
            "ts": call.ts,
            "session": call.session,
            "call_id": call.call_id,
            "tool": call.name,
            "args": redact(call.args, self.redact_keys),
            "decision": decision.action,
            "reasons": [c for c, _ in decision.reasons],
            "prev": self._prev,
        }
        entry["hash"] = hashlib.sha256(_canonical(entry)).hexdigest()
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self._prev, self._seq = entry["hash"], entry["seq"]
        return entry


def _scan(path: Path) -> tuple[bool, list[str], str, int]:
    prev, count, problems = GENESIS, 0, []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"line {lineno}: not valid JSON")
            break
        stored = entry.pop("hash", None)
        if entry.get("prev") != prev:
            problems.append(f"line {lineno}: chain broken (prev does not match line {lineno - 1})")
            break
        if hashlib.sha256(_canonical(entry)).hexdigest() != stored:
            problems.append(f"line {lineno}: contents were changed after writing")
            break
        if entry.get("seq") != count + 1:
            problems.append(f"line {lineno}: sequence number {entry.get('seq')} expected {count + 1}")
            break
        prev, count = stored, count + 1
    return (not problems), problems, prev, count


def verify_audit(path: str | Path) -> tuple[bool, list[str], int]:
    ok, problems, _, count = _scan(Path(path))
    return ok, problems, count
