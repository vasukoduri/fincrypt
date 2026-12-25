"""Realistic, irreversible test data.

``fincrypt mask`` turns production-like data into safe copies for development and QA: SSNs and cards stay
valid-looking (same format, same BIN and last digits if the policy keeps them, Luhn-valid), emails stay
emails, and the same input always gives the same output within a run, so joins between masked tables
still work. The masking key is random and thrown away unless you pass one, so nothing can be reversed.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets

from .cipher import FieldCipher, FormatError
from .frame import MARKER, _from_columns, _kind, _missing, _to_columns
from .keystore import KeySet, _hkdf
from .policy import Policy


class Masker:
    """Mask the policy's columns (and the subject column) of plaintext data."""

    def __init__(self, policy: Policy | dict | str | os.PathLike, key: bytes | None = None):
        self.policy = Policy.load(policy)
        self.key = key or secrets.token_bytes(32)
        if len(self.key) != 32:
            raise ValueError("masking key must be 32 bytes")
        self._sets = {c: KeySet.derive(_hkdf(self.key, b"mask/" + c.encode(), 32)) for c in self.policy.columns}
        self._fpe = {
            c: FieldCipher(c, "fpe", r.keep_first, r.keep_last, r.luhn)
            for c, r in self.policy.columns.items()
            if r.mode == "fpe"
        }

    def _h(self, col: str, v: object, n: int = 10) -> str:
        d = hmac.new(self.key, f"{col}\x00{v}".encode(), hashlib.sha256).hexdigest()
        return d[:n]

    def mask_value(self, col: str, v: object) -> object:
        if _missing(v):
            return None
        if col in self._fpe:
            try:
                return self._fpe[col].encrypt(self._sets[col], v, on_invalid="error")
            except FormatError:
                pass
        s = str(v)
        if "@" in s and "." in s.split("@")[-1]:
            return f"user_{self._h(col, v)}@example.com"
        if isinstance(v, bool):
            return v
        if isinstance(v, int):
            return int(self._h(col, v, 12), 16) % (10 ** max(len(str(abs(v))), 1))
        return f"{col}_{self._h(col, v)}"

    def mask(self, data):
        kind = _kind(data)
        cols, meta = _to_columns(data, kind)
        if MARKER in cols:
            raise ValueError("this data is fincrypt-encrypted; mask the plaintext source instead")
        targets = [c for c in self.policy.columns if c in cols]
        sc = self.policy.subject_column
        for c in targets:
            cols[c] = [self.mask_value(c, v) for v in cols[c]]
        if sc in cols:
            cols[sc] = [None if _missing(v) else f"subj_{self._h(sc, v, 12)}" for v in cols[sc]]
        return _from_columns(cols, kind, meta, None)
