import json

from ledgerverify import GENESIS, Ledger, verify
from ledgerverify.cli import main


def make(n=3):
    l = Ledger()
    for i in range(n):
        l.append({"event": "e", "i": i})
    return l


def test_intact_chain_verifies():
    l = make()
    r = l.verify()
    assert r.ok and r.entries == 3 and r.head == l.head


def test_empty_chain_is_ok():
    assert verify([]).ok and verify([]).head == GENESIS


def test_payload_tamper_names_first_broken_entry():
    l = make()
    l.entries[1]["payload"]["i"] = 99
    r = l.verify()
    assert not r.ok and r.first_broken_seq == 2


def test_rehashing_one_entry_breaks_the_next_link():
    from ledgerverify import entry_hash
    l = make()
    l.entries[0]["payload"]["i"] = 42
    l.entries[0]["hash"] = entry_hash(GENESIS, 1, l.entries[0]["payload"])
    assert l.verify().first_broken_seq == 2


def test_removed_middle_entry_detected():
    l = make()
    del l.entries[1]
    assert not l.verify().ok


def test_tail_removal_only_detected_with_anchor():
    l = make()
    anchor = l.head
    l.entries.pop()
    assert l.verify().ok                 # known limit
    r = l.verify(anchor)
    assert not r.ok and "anchored head" in r.reason


def test_key_order_does_not_matter():
    from ledgerverify import entry_hash
    assert entry_hash(GENESIS, 1, {"a": 1, "b": 2}) == entry_hash(GENESIS, 1, {"b": 2, "a": 1})


def test_unicode_payload_roundtrip(tmp_path):
    l = Ledger()
    l.append({"név": "Árvíztűrő tükörfúrógép"})
    p = tmp_path / "l.jsonl"
    l.dump_jsonl(str(p))
    assert Ledger.load_jsonl(str(p)).verify().ok


def test_cli_verify_ok_and_broken(tmp_path, capsys):
    l = make()
    p = tmp_path / "l.jsonl"
    l.dump_jsonl(str(p))
    assert main(["verify", str(p)]) == 0
    lines = p.read_text().splitlines()
    e = json.loads(lines[1]); e["payload"]["i"] = 7
    lines[1] = json.dumps(e)
    p.write_text("\n".join(lines) + "\n")
    assert main(["verify", str(p)]) == 1
    assert "entry 2" in capsys.readouterr().err


def test_cli_demo_runs(capsys):
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "intact: True" in out and "first broken entry = 2" in out
