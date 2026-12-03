"""Run: python examples/audit_demo.py   (from the repo root, after `pip install -e .[shred]`)"""
from ledgerverify import Ledger
from ledgerverify.shred import KeyStore

keys, ledger = KeyStore(), Ledger()
ledger.append({"event": "auditee.registered", "contact_sealed": keys.seal("auditee-7", "Jane Doe <jane@example.com>")})
ledger.append({"event": "finding.created", "id": "F-1", "rating": "high"})
print("chain ok:", ledger.verify().ok)

print("before erasure:", keys.open("auditee-7", ledger.entries[0]["payload"]["contact_sealed"]))
keys.erase("auditee-7")
print("after erasure :", keys.open("auditee-7", ledger.entries[0]["payload"]["contact_sealed"]))
print("chain still ok:", ledger.verify().ok)
