"""FF1 format-preserving encryption (NIST SP 800-38G).

Encrypts a string of numerals in a given radix to another string of the same length and radix, so a
16-digit card number stays 16 digits. Verified against the NIST sample vectors in the test suite.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DIGITS = "0123456789"
ALNUM = "0123456789abcdefghijklmnopqrstuvwxyz"
ROUNDS = 10


class FF1:
    """FF1 with AES. ``key`` is 16, 24 or 32 bytes."""

    def __init__(self, key: bytes, radix: int = 10, alphabet: str | None = None):
        if len(key) not in (16, 24, 32):
            raise ValueError("FF1 key must be 16, 24 or 32 bytes")
        if not 2 <= radix <= 36 and alphabet is None:
            raise ValueError("radix must be between 2 and 36 unless an alphabet is given")
        self.radix = radix
        self.alphabet = alphabet or ALNUM[:radix]
        if len(self.alphabet) != radix or len(set(self.alphabet)) != radix:
            raise ValueError("alphabet must have exactly `radix` distinct characters")
        self._index = {ch: i for i, ch in enumerate(self.alphabet)}
        self._ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # stateless, so one context is reused

    # -- helpers -----------------------------------------------------------------------------
    def _aes(self, block: bytes) -> bytes:
        return self._ecb.update(block)

    def _mac(self, state: int, data: bytes) -> int:
        """Continue a CBC-MAC (as an int) over ``data``, a multiple of 16 bytes."""
        enc = self._ecb.update
        for k in range(0, len(data), 16):
            state = int.from_bytes(enc((state ^ int.from_bytes(data[k : k + 16], "big")).to_bytes(16, "big")), "big")
        return state

    def _num(self, s: str) -> int:
        n = 0
        for ch in s:
            n = n * self.radix + self._index[ch]
        return n

    def _str(self, n: int, length: int) -> str:
        out = []
        for _ in range(length):
            n, r = divmod(n, self.radix)
            out.append(self.alphabet[r])
        return "".join(reversed(out))

    def _check(self, x: str) -> None:
        n = len(x)
        if n < 2:
            raise ValueError("FF1 needs at least 2 numerals")
        if self.radix**n < 100:
            raise ValueError("FF1 domain too small (radix**length must be at least 100)")
        bad = [ch for ch in x if ch not in self._index]
        if bad:
            raise ValueError(f"character {bad[0]!r} is not in the FF1 alphabet")

    def _rounds(self, x: str, tweak: bytes, decrypt: bool) -> str:
        self._check(x)
        radix, n, t = self.radix, len(x), len(tweak)
        u = n // 2
        v = n - u
        a, b = x[:u], x[u:]
        b_len = ((radix**v - 1).bit_length() + 7) // 8
        d = 4 * ((b_len + 3) // 4) + 4
        p = bytes([1, 2, 1]) + radix.to_bytes(3, "big") + bytes([10, u % 256]) + n.to_bytes(4, "big")
        p += t.to_bytes(4, "big")
        pad = bytes((-t - b_len - 1) % 16)
        # P and the whole blocks of tweak+pad are the same in every round: MAC them once
        prefix = tweak + pad
        full = len(prefix) // 16 * 16
        state0 = self._mac(self._mac(0, p), prefix[:full])
        rest = prefix[full:]
        order = range(ROUNDS - 1, -1, -1) if decrypt else range(ROUNDS)
        for i in order:
            src = a if decrypt else b
            r = self._mac(state0, rest + bytes([i]) + self._num(src).to_bytes(b_len, "big")).to_bytes(16, "big")
            s = r
            j = 1
            while len(s) < d:
                s += self._aes((int.from_bytes(r, "big") ^ j).to_bytes(16, "big"))
                j += 1
            y = int.from_bytes(s[:d], "big")
            m = u if i % 2 == 0 else v
            if decrypt:
                c = (self._num(b) - y) % (radix**m)
                b, a = a, self._str(c, m)
            else:
                c = (self._num(a) + y) % (radix**m)
                a, b = b, self._str(c, m)
        return a + b

    # -- public ------------------------------------------------------------------------------
    def encrypt(self, x: str, tweak: bytes = b"") -> str:
        return self._rounds(x, tweak, decrypt=False)

    def decrypt(self, x: str, tweak: bytes = b"") -> str:
        return self._rounds(x, tweak, decrypt=True)
