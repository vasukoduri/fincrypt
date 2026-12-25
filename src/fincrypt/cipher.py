"""Value-level encryption modes.

=============  ============================================  =========================  =================
mode           output                                        equal inputs give          reversible
=============  ============================================  =========================  =================
randomized     ``fc1r:<base64>`` (AES-256-GCM)               different outputs          yes
deterministic  ``fc1d:<base64>`` (AES-SIV)                   the same output (joins)    yes
fpe            same format: ``4111-...`` stays 16 digits     the same output            yes
               (FF1, NIST SP 800-38G)
hmac           ``fc1h:<base64>`` (HMAC-SHA256 token)         the same output            no
=============  ============================================  =========================  =================

Every ciphertext is bound to its column name, so a value moved to another column fails to decrypt
instead of decrypting to the wrong thing. Randomized and deterministic ciphertexts also record the
Python type, so ints, floats, dates and booleans come back as the same type.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import secrets
from decimal import Decimal

from cryptography.exceptions import InvalidTag

from .errors import IntegrityError
from .keystore import KeySet

PREFIX = {"randomized": "fc1r:", "deterministic": "fc1d:", "hmac": "fc1h:"}
MODES = ("randomized", "deterministic", "fpe", "hmac")
FPE_MIN_DIGITS = 6  # NIST SP 800-38G Rev. 1 requires a domain of at least one million values
MAX_CYCLE_WALK = 10_000


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# -- typed plaintext ---------------------------------------------------------------------------
def _pack(v: object) -> bytes:
    if isinstance(v, bool):
        return b"b" + (b"1" if v else b"0")
    if isinstance(v, int):
        return b"i" + str(v).encode()
    if isinstance(v, float):
        return b"f" + repr(v).encode()
    if isinstance(v, Decimal):
        return b"n" + str(v).encode()
    if isinstance(v, dt.datetime):
        return b"t" + v.isoformat().encode()
    if isinstance(v, dt.date):
        return b"d" + v.isoformat().encode()
    if isinstance(v, bytes):
        return b"y" + v
    return b"s" + str(v).encode()


def _unpack(b: bytes) -> object:
    tag, body = b[:1], b[1:]
    if tag == b"s":
        return body.decode()
    if tag == b"i":
        return int(body)
    if tag == b"f":
        return float(body)
    if tag == b"b":
        return body == b"1"
    if tag == b"n":
        return Decimal(body.decode())
    if tag == b"t":
        return dt.datetime.fromisoformat(body.decode())
    if tag == b"d":
        return dt.date.fromisoformat(body.decode())
    if tag == b"y":
        return bytes(body)
    raise IntegrityError("unknown value type in ciphertext")


def _aad(column: str) -> bytes:
    return b"fincrypt/col/" + column.encode()


# -- format-preserving helpers ---------------------------------------------------------------
def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _split_digits(value: str) -> tuple[str, list[int]]:
    pos = [i for i, ch in enumerate(value) if "0" <= ch <= "9"]
    return "".join(value[i] for i in pos), pos


def _join_digits(template: str, pos: list[int], digits: str) -> str:
    out = list(template)
    for p, d in zip(pos, digits, strict=True):
        out[p] = d
    return "".join(out)


class FormatError(ValueError):
    """The value can't be format-preserving encrypted (too few digits, failed Luhn check...)."""


# -- the cipher --------------------------------------------------------------------------------
class FieldCipher:
    """Encrypts and decrypts single values for one column."""

    def __init__(self, column: str, mode: str, keep_first: int = 0, keep_last: int = 0, luhn: bool = False):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; use one of {', '.join(MODES)}")
        self.column, self.mode, self.luhn = column, mode, luhn
        self.keep_first, self.keep_last = keep_first, keep_last
        self.aad = _aad(column)

    # randomized ------------------------------------------------------------------------------
    def _gcm_enc(self, ks: KeySet, v: object) -> str:
        nonce = secrets.token_bytes(12)
        return PREFIX["randomized"] + _b64e(nonce + ks.aesgcm.encrypt(nonce, _pack(v), self.aad))

    def _gcm_dec(self, ks: KeySet, s: str) -> object:
        raw = _b64d(s[5:])
        try:
            return _unpack(ks.aesgcm.decrypt(raw[:12], raw[12:], self.aad))
        except InvalidTag:
            raise IntegrityError(f"ciphertext in `{self.column}` failed authentication") from None

    # deterministic ---------------------------------------------------------------------------
    def _siv_enc(self, ks: KeySet, v: object) -> str:
        return PREFIX["deterministic"] + _b64e(ks.aessiv.encrypt(_pack(v), [self.aad]))

    def _siv_dec(self, ks: KeySet, s: str) -> object:
        try:
            return _unpack(ks.aessiv.decrypt(_b64d(s[5:]), [self.aad]))
        except InvalidTag:
            raise IntegrityError(f"ciphertext in `{self.column}` failed authentication") from None

    # format-preserving -----------------------------------------------------------------------
    def _fpe(self, ks: KeySet, value: str, decrypt: bool) -> str:
        digits, pos = _split_digits(value)
        h, k = self.keep_first, self.keep_last
        head, core, tail = digits[:h], digits[h : len(digits) - k], digits[len(digits) - k :] if k else ""
        if len(core) < FPE_MIN_DIGITS:
            raise FormatError(f"needs at least {FPE_MIN_DIGITS} digits to encrypt, got {len(core)}")
        if self.luhn and not decrypt and not luhn_valid(digits):
            raise FormatError("fails the Luhn check, so it can't stay Luhn-valid")
        ff1 = ks.ff1_cipher
        tweak = self.aad + b"|" + head.encode() + b"|" + tail.encode()
        step = ff1.decrypt if decrypt else ff1.encrypt
        out = step(core, tweak)
        if self.luhn:  # cycle-walk until the whole number passes Luhn again (about 10 steps on average)
            for _ in range(MAX_CYCLE_WALK):
                if luhn_valid(head + out + tail):
                    break
                out = step(out, tweak)
            else:
                raise FormatError("cycle walk did not converge")
        return _join_digits(value, pos, head + out + tail)

    # public ----------------------------------------------------------------------------------
    def encrypt(self, ks: KeySet, v: object, on_invalid: str = "randomize") -> object:
        if v is None:
            return None
        if self.mode == "randomized":
            return self._gcm_enc(ks, v)
        if self.mode == "deterministic":
            return self._siv_enc(ks, v)
        if self.mode == "hmac":
            return PREFIX["hmac"] + _b64e(hmac.new(ks.mac, self.aad + b"|" + _pack(v), hashlib.sha256).digest()[:24])
        s = str(v)
        if s == "":
            return s
        try:
            return self._fpe(ks, s, decrypt=False)
        except FormatError:
            if on_invalid == "randomize":  # never leave a value in clear text just because it's malformed
                return self._gcm_enc(ks, v)
            raise

    def decrypt(self, ks: KeySet, v: object) -> object:
        if v is None or v == "":
            return v
        s = str(v)
        if s.startswith("fc1r:"):
            return self._gcm_dec(ks, s)
        if s.startswith("fc1d:"):
            return self._siv_dec(ks, s)
        if s.startswith("fc1h:"):
            return s  # one-way token
        if self.mode == "fpe":
            return self._fpe(ks, s, decrypt=True)
        raise IntegrityError(f"value in `{self.column}` is not a fincrypt ciphertext")
