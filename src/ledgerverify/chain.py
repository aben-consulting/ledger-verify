"""Append-only, hash-chained log with a verifier that names the first broken entry.

Each entry's hash covers: previous hash, sequence number, canonical JSON payload.
This detects modification of any entry and reordering/removal in the middle.
It does NOT detect removal of the tail unless you keep the head hash elsewhere
(pass it to ``verify(expected_head=...)``).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

GENESIS = "0" * 64


def canonical_json(payload: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8 characters kept."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(prev_hash: str, seq: int, payload: Any) -> str:
    data = f"{prev_hash}|{seq}|{canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(data).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    first_broken_seq: Optional[int] = None
    reason: Optional[str] = None
    head: str = GENESIS

    def __bool__(self) -> bool:  # pragma: no cover - convenience
        return self.ok


def verify(entries: Iterable[dict], expected_head: Optional[str] = None) -> VerifyResult:
    """Check a sequence of entries ``{"seq", "payload", "prev", "hash"}``.

    Returns a VerifyResult. If ``expected_head`` is given (a head hash you stored
    outside the log), a shorter or different chain is reported too.
    """
    prev = GENESIS
    count = 0
    for expected_seq, e in enumerate(entries, start=1):
        count = expected_seq
        if e.get("seq") != expected_seq:
            return VerifyResult(False, count, e.get("seq", expected_seq), "sequence gap or reorder", prev)
        if e.get("prev") != prev:
            return VerifyResult(False, count, expected_seq, "previous-hash link broken", prev)
        if e.get("hash") != entry_hash(prev, expected_seq, e.get("payload")):
            return VerifyResult(False, count, expected_seq, "entry content does not match its hash", prev)
        prev = e["hash"]
    if expected_head is not None and prev != expected_head:
        return VerifyResult(False, count, count + 1, "head differs from the anchored head (tail removed or replaced?)", prev)
    return VerifyResult(True, count, None, None, prev)


@dataclass
class Ledger:
    entries: list = field(default_factory=list)

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def append(self, payload: Any) -> dict:
        seq = len(self.entries) + 1
        e = {"seq": seq, "payload": payload, "prev": self.head,
             "hash": entry_hash(self.head, seq, payload)}
        self.entries.append(e)
        return e

    def verify(self, expected_head: Optional[str] = None) -> VerifyResult:
        return verify(self.entries, expected_head)

    # --- JSON Lines persistence (one entry per line) -------------------
    def dump_jsonl(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            for e in self.entries:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")

    @classmethod
    def load_jsonl(cls, path: str) -> "Ledger":
        with open(path, encoding="utf-8") as f:
            return cls([json.loads(line) for line in f if line.strip()])
