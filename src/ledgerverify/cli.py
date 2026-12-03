"""Command line: verify a JSONL ledger file, or run a self-contained demo."""
from __future__ import annotations

import argparse
import sys

from .chain import Ledger


def _demo() -> int:
    ledger = Ledger()
    ledger.append({"event": "finding.created", "id": "F-1", "rating": "high"})
    ledger.append({"event": "finding.approved", "id": "F-1", "by": "reviewer"})
    ledger.append({"event": "deadline.extended", "id": "A-1", "reason": "vendor delay"})
    anchored = ledger.head
    print("intact:", ledger.verify(anchored).ok)
    ledger.entries[1]["payload"]["by"] = "someone-else"  # tamper with entry 2
    r = ledger.verify(anchored)
    print(f"tampered: first broken entry = {r.first_broken_seq} ({r.reason})")
    ledger.entries[1]["payload"]["by"] = "reviewer"       # restore
    ledger.entries.pop()                                   # remove the tail
    r = ledger.verify()
    print("tail removed, no anchor  : verifies ->", r.ok, "(undetected without an anchored head)")
    r = ledger.verify(anchored)
    print("tail removed, with anchor: verifies ->", r.ok, f"({r.reason})")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ledger-verify")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify a JSONL ledger file")
    v.add_argument("file")
    v.add_argument("--head", help="head hash stored outside the log (detects removed tail)")
    sub.add_parser("demo", help="run the built-in tamper demo")
    a = p.parse_args(argv)
    if a.cmd == "demo":
        return _demo()
    r = Ledger.load_jsonl(a.file).verify(a.head)
    if r.ok:
        print(f"OK: {r.entries} entries, head {r.head}")
        return 0
    print(f"BROKEN at entry {r.first_broken_seq}: {r.reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
