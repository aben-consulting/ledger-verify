"""Crypto-shredding sketch: seal personal data under a per-subject key.

Put only the sealed blob in the log. To erase a person, destroy their key:
the ciphertext (and therefore every hash in the chain) stays unchanged but can
no longer be read. Requires the optional dependency ``cryptography``.

Teaching sketch: keys live in memory. A real system wraps subject keys under a
master key held in a KMS/HSM and persists them outside the log.
"""
from __future__ import annotations

import base64
import os
from typing import Dict, Optional

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as exc:  # pragma: no cover
    raise ImportError("ledgerverify.shred needs: pip install 'ledger-verify[shred]'") from exc


class KeyStore:
    def __init__(self) -> None:
        self._keys: Dict[str, bytes] = {}

    def seal(self, subject: str, plaintext: str) -> str:
        key = self._keys.setdefault(subject, AESGCM.generate_key(bit_length=256))
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), subject.encode("utf-8"))
        return base64.b64encode(nonce + ct).decode("ascii")

    def open(self, subject: str, sealed: str) -> Optional[str]:
        key = self._keys.get(subject)
        if key is None:
            return None  # erased
        raw = base64.b64decode(sealed)
        return AESGCM(key).decrypt(raw[:12], raw[12:], subject.encode("utf-8")).decode("utf-8")

    def erase(self, subject: str) -> bool:
        return self._keys.pop(subject, None) is not None
