import pytest

pytest.importorskip("cryptography")

from ledgerverify import Ledger
from ledgerverify.shred import KeyStore


def test_seal_open_erase_keeps_chain_valid():
    ks, l = KeyStore(), Ledger()
    sealed = ks.seal("client-42", "Jane Doe")
    l.append({"event": "client.created", "name_sealed": sealed})
    assert ks.open("client-42", sealed) == "Jane Doe"
    assert ks.erase("client-42") is True
    assert ks.open("client-42", sealed) is None
    assert l.verify().ok                       # chain untouched by erasure


def test_wrong_subject_cannot_open():
    ks = KeyStore()
    sealed = ks.seal("a", "secret")
    ks.seal("b", "other")
    from cryptography.exceptions import InvalidTag
    with pytest.raises(InvalidTag):
        ks.open("b", sealed)


def test_erase_unknown_subject_returns_false():
    assert KeyStore().erase("nobody") is False
