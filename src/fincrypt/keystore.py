"""Per-subject key storage with envelope encryption, crypto-shredding, legal holds and retention expiry.

Every subject (customer) gets random data keys (DEKs), stored only wrapped under a master key (KEK).
A subject can have several keys: one per *purpose* (``marketing``, ``kyc``...) and, when the policy
sets a retention period, one per *period* (``2026-12``). Destroying keys erases data at three levels:

* the whole subject (``shred``): every key of the customer
* one purpose of a subject (``shred(..., purpose="marketing")``): e.g. marketing data, keeping KYC records
* everything older than a period (``expire``): retention, for all subjects not under legal hold

Key ids look like ``sub_abc`` (default purpose, no period), ``sub_abc#marketing`` and
``sub_abc#default@2026-12``.

Tables::

    subject_keys(key_id, token, purpose, period, kek_version, wrapped, created_at)
    scoped_keys(name, kek_version, wrapped, created_at)    index, certificate and column-wide keys
    tombstones(key, shredded_at, reason)                   "sub_abc", "sub_abc#marketing" or an exact key id
    holds(token, reason, placed_at, actor)                 legal holds: these subjects can't be shredded
    meta(k, v)                                             e.g. expired_before = 2019-12
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import FincryptError, KeyNotFound

DEFAULT_PURPOSE = "default"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS subject_keys (
    key_id TEXT PRIMARY KEY, token TEXT NOT NULL, purpose TEXT NOT NULL, period TEXT NOT NULL,
    kek_version INTEGER NOT NULL, wrapped BLOB NOT NULL, created_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS subject_keys_token ON subject_keys (token);
CREATE INDEX IF NOT EXISTS subject_keys_period ON subject_keys (period);
CREATE TABLE IF NOT EXISTS scoped_keys (
    name TEXT PRIMARY KEY, kek_version INTEGER NOT NULL, wrapped BLOB NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tombstones (key TEXT PRIMARY KEY, shredded_at REAL NOT NULL, reason TEXT);
CREATE TABLE IF NOT EXISTS holds (token TEXT PRIMARY KEY, reason TEXT, placed_at REAL NOT NULL, actor TEXT);
"""


# --------------------------------------------------------------------------------------------
# key ids
# --------------------------------------------------------------------------------------------
def make_key_id(token: str, purpose: str = DEFAULT_PURPOSE, period: str = "") -> str:
    kid = token if purpose == DEFAULT_PURPOSE else f"{token}#{purpose}"
    return f"{token}#{purpose}@{period}" if period else kid


def parse_key_id(key_id: str) -> tuple[str, str, str]:
    """(token, purpose, period). Accepts token-level and purpose-level tombstone keys too."""
    rest, _, period = key_id.partition("@")
    token, _, purpose = rest.partition("#")
    return token, purpose or DEFAULT_PURPOSE, period


# --------------------------------------------------------------------------------------------
# Master keys
# --------------------------------------------------------------------------------------------
class MasterKeys:
    """Versioned master keys (KEKs). Wraps and unwraps data keys with AES-256-GCM.

    Use :class:`fincrypt.kms.KmsMasterKeys` to keep the master key encrypted by AWS KMS, or subclass and
    override :meth:`wrap` and :meth:`unwrap` for another KMS or an HSM.
    """

    def __init__(self, keys: dict[int, bytes], active: int):
        if active not in keys:
            raise FincryptError(f"active master key version {active} is missing")
        for v, k in keys.items():
            if len(k) != 32:
                raise FincryptError(f"master key version {v} must be 32 bytes")
        self.keys = dict(keys)
        self.active = active

    @classmethod
    def generate(cls) -> MasterKeys:
        return cls({1: secrets.token_bytes(32)}, 1)

    @classmethod
    def load(cls, path: str | os.PathLike) -> MasterKeys:
        data = json.loads(Path(path).read_text())
        if data.get("provider") == "aws-kms":
            from .kms import KmsMasterKeys

            return KmsMasterKeys.from_dict(data)
        return cls({int(v): base64.b64decode(k) for v, k in data["keys"].items()}, int(data["active"]))

    @classmethod
    def from_env(cls, var: str = "FINCRYPT_MASTER_KEY") -> MasterKeys:
        raw = os.environ.get(var)
        if not raw:
            raise FincryptError(f"environment variable {var} is not set")
        return cls({1: base64.b64decode(raw)}, 1)

    def to_dict(self) -> dict:
        return {"active": self.active, "keys": {str(v): base64.b64encode(k).decode() for v, k in self.keys.items()}}

    def save(self, path: str | os.PathLike) -> None:
        fd = os.open(Path(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.to_dict(), f, indent=2)

    def _new_key(self) -> bytes:
        return secrets.token_bytes(32)

    def add_version(self) -> int:
        v = max(self.keys) + 1
        self.keys[v] = self._new_key()
        self.active = v
        return v

    def retire(self, version: int) -> None:
        if version == self.active:
            raise FincryptError("can't retire the active master key")
        self.keys.pop(version, None)

    def wrap(self, dek: bytes, aad: bytes) -> tuple[int, bytes]:
        nonce = secrets.token_bytes(12)
        return self.active, nonce + AESGCM(self.keys[self.active]).encrypt(nonce, dek, aad)

    def unwrap(self, version: int, blob: bytes, aad: bytes) -> bytes:
        if version not in self.keys:
            raise FincryptError(f"master key version {version} is not loaded (retired too early?)")
        return AESGCM(self.keys[version]).decrypt(blob[:12], blob[12:], aad)


# --------------------------------------------------------------------------------------------
# Derived keys
# --------------------------------------------------------------------------------------------
def _hkdf(dek: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=b"fincrypt/v1/" + info).derive(dek)


@dataclass(frozen=True)
class KeySet:
    """Keys derived from one data key, one per encryption mode."""

    gcm: bytes  # randomized: AES-256-GCM
    siv: bytes  # deterministic: AES-SIV (512-bit key = AES-256)
    ff1: bytes  # format-preserving: FF1 with AES-256
    mac: bytes  # one-way tokens: HMAC-SHA256

    @cached_property
    def aesgcm(self) -> AESGCM:
        return AESGCM(self.gcm)

    @cached_property
    def aessiv(self) -> AESSIV:
        return AESSIV(self.siv)

    @cached_property
    def ff1_cipher(self):
        from .ff1 import FF1

        return FF1(self.ff1)

    @classmethod
    def derive(cls, dek: bytes) -> KeySet:
        return cls(_hkdf(dek, b"gcm", 32), _hkdf(dek, b"siv", 64), _hkdf(dek, b"ff1", 32), _hkdf(dek, b"mac", 32))


# --------------------------------------------------------------------------------------------
# results
# --------------------------------------------------------------------------------------------
@dataclass
class ShredResult:
    requested: int
    shredded: int  # subjects that had keys destroyed now
    already_shredded: int
    unknown: int  # never had a key; recorded so they never get one
    held: int = 0  # under legal hold: nothing destroyed
    keys_destroyed: int = 0
    purpose: str | None = None
    held_tokens: list[str] = field(default_factory=list)


@dataclass
class ExpireResult:
    before: str
    purpose: str | None
    keys_destroyed: int
    held_keys_kept: int


@dataclass
class RotationResult:
    rewrapped: int
    old_versions: list[int]
    new_version: int
    seconds: float


# --------------------------------------------------------------------------------------------
# Keystore
# --------------------------------------------------------------------------------------------
class Keystore:
    """A SQLite keystore of per-subject data keys.

    >>> ks = Keystore.create("keys.db", "master.json")   # doctest: +SKIP
    >>> ks.shred(["CUST-1042"], reason="GDPR erasure request #881")   # doctest: +SKIP
    """

    def __init__(self, path: str | os.PathLike, master: MasterKeys):
        self.path = str(path)
        self.master = master
        self.db = sqlite3.connect(self.path, isolation_level=None)
        # Overwrite deleted content with zeros, and keep no write-ahead log that could hold old pages.
        self.db.execute("PRAGMA secure_delete = ON")
        self.db.execute("PRAGMA journal_mode = DELETE")
        self.db.executescript(SCHEMA)
        self._cache: dict[str, KeySet] = {}
        self._scoped: dict[str, KeySet] = {}
        self._index_key = self._scoped_dek("__index__")

    # -- construction --------------------------------------------------------------------------
    @classmethod
    def create(cls, path: str | os.PathLike, master: MasterKeys | str | os.PathLike | None = None) -> Keystore:
        """Create a new keystore. ``master`` is a :class:`MasterKeys`, or a key file path that is loaded if it
        exists and otherwise created with a new random master key."""
        if Path(path).exists():
            raise FincryptError(f"{path} already exists")
        if isinstance(master, MasterKeys):
            mk = master
        elif master and Path(master).exists():
            mk = MasterKeys.load(master)
        else:
            mk = MasterKeys.generate()
            if master:
                mk.save(master)
        Path(path).touch(mode=0o600)
        return cls(path, mk)

    @classmethod
    def open(cls, path: str | os.PathLike, master: MasterKeys | str | os.PathLike | None = None) -> Keystore:
        """Open an existing keystore. ``master`` is a :class:`MasterKeys`, a key file path, or None for
        the ``FINCRYPT_MASTER_KEY`` environment variable."""
        if not Path(path).exists():
            raise FincryptError(f"keystore {path} not found (create one with `fincrypt init`)")
        if master is None:
            mk = MasterKeys.from_env()
        elif isinstance(master, MasterKeys):
            mk = master
        else:
            mk = MasterKeys.load(master)
        return cls(path, mk)

    def close(self) -> None:
        self.db.close()

    def __del__(self):
        try:
            self.db.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _tx(self):
        db = self.db

        class _T:
            def __enter__(self):
                db.execute("BEGIN")

            def __exit__(self, et, *_):
                db.execute("ROLLBACK" if et else "COMMIT")

        return _T()

    def _in(self, sql: str, values: list, extra: tuple = ()) -> list[tuple]:
        """Run ``sql`` (with one ``{}`` placeholder for an IN list) in chunks."""
        out: list[tuple] = []
        for k in range(0, len(values), 500):
            chunk = values[k : k + 500]
            out.extend(self.db.execute(sql.format(",".join("?" * len(chunk))), [*chunk, *extra]).fetchall())
        return out

    # -- tokens ----------------------------------------------------------------------------------
    def token(self, subject: object) -> str:
        """Pseudonymous, stable token for a subject id. Same subject, same token, so tokenized
        subject columns still join; the subject id itself is never stored."""
        mac = hmac.new(self._index_key, str(subject).encode(), hashlib.sha256).digest()
        return "sub_" + base64.b32encode(mac[:15]).decode().lower()

    # -- scoped (column-wide) keys -------------------------------------------------------------
    def _scoped_dek(self, name: str) -> bytes:
        aad = b"fincrypt/scoped/" + name.encode()
        row = self.db.execute("SELECT kek_version, wrapped FROM scoped_keys WHERE name = ?", (name,)).fetchone()
        if row:
            return self.master.unwrap(row[0], row[1], aad)
        dek = secrets.token_bytes(32)
        version, wrapped = self.master.wrap(dek, aad)
        self.db.execute("INSERT INTO scoped_keys VALUES (?, ?, ?, ?)", (name, version, wrapped, time.time()))
        return dek

    def scoped_keys(self, name: str) -> KeySet:
        """Keys for a column-wide scope. Not tied to any subject, so shredding doesn't affect them."""
        if name not in self._scoped:
            self._scoped[name] = KeySet.derive(self._scoped_dek("global:" + name))
        return self._scoped[name]

    def signing_key(self) -> bytes:
        """HMAC key for erasure certificates."""
        return _hkdf(self._scoped_dek("__certificate__"), b"certificate", 32)

    # -- expiry and holds ----------------------------------------------------------------------
    def _meta(self, k: str) -> str | None:
        row = self.db.execute("SELECT v FROM meta WHERE k = ?", (k,)).fetchone()
        return row[0] if row else None

    def expired_before(self, purpose: str) -> str:
        """Latest expiry cutoff for ``purpose`` (an empty string if none)."""
        return max(self._meta("expired_before") or "", self._meta(f"expired_before#{purpose}") or "")

    def held_tokens(self, tokens: Iterable[str]) -> set[str]:
        return {r[0] for r in self._in("SELECT token FROM holds WHERE token IN ({})", list(dict.fromkeys(tokens)))}

    # -- subject keys --------------------------------------------------------------------------
    @staticmethod
    def _aad(key_id: str) -> bytes:
        return b"fincrypt/subject/" + key_id.encode()

    def _dead(self, key_ids: list[str]) -> set[str]:
        """Key ids that must never be (re)created or used: shredded at any level, or expired."""
        parsed = {k: parse_key_id(k) for k in key_ids}
        candidates = set(key_ids)
        for tok, pur, _ in parsed.values():
            candidates.add(tok)
            candidates.add(f"{tok}#{pur}")
        stones = {r[0] for r in self._in("SELECT key FROM tombstones WHERE key IN ({})", list(candidates))}
        held = self.held_tokens(t for t, _, _ in parsed.values())
        dead = set()
        for k, (tok, pur, per) in parsed.items():
            if k in stones or tok in stones or f"{tok}#{pur}" in stones:
                dead.add(k)
            elif per and tok not in held and per < self.expired_before(pur):
                dead.add(k)
        return dead

    def keys_for(self, key_ids: Iterable[str], create: bool) -> dict[str, KeySet | None]:
        """Key sets for many key ids at once. Shredded or expired ids map to None. With ``create`` missing
        keys are generated (never for a dead id); without it an unknown id raises :class:`KeyNotFound`."""
        ids = list(dict.fromkeys(key_ids))
        wanted = [k for k in ids if k not in self._cache]
        if wanted:
            found = {
                r[0]: (r[1], r[2])
                for r in self._in("SELECT key_id, kek_version, wrapped FROM subject_keys WHERE key_id IN ({})", wanted)
            }
            missing = [k for k in wanted if k not in found]
            dead = self._dead(wanted) if wanted else set()
            for k in list(found):
                if k in dead:  # expired by a cutoff but not yet physically removed
                    found.pop(k)
            if create:
                new = [k for k in missing if k not in dead]
                if new:
                    with self._tx():
                        for kid in new:
                            dek = secrets.token_bytes(32)
                            ver, wrapped = self.master.wrap(dek, self._aad(kid))
                            tok, pur, per = parse_key_id(kid)
                            self.db.execute(
                                "INSERT INTO subject_keys VALUES (?, ?, ?, ?, ?, ?, ?)",
                                (kid, tok, pur, per, ver, wrapped, time.time()),
                            )
                            self._cache[kid] = KeySet.derive(dek)
            else:
                unknown = [k for k in missing if k not in dead]
                if unknown:
                    raise KeyNotFound(
                        f"no key for {len(unknown)} key id(s) and no shred record; is this the right keystore?"
                    )
            for kid, (ver, wrapped) in found.items():
                self._cache[kid] = KeySet.derive(self.master.unwrap(ver, wrapped, self._aad(kid)))
        return {k: self._cache.get(k) for k in ids}

    def keys_for_tokens(self, tokens: Iterable[str], create: bool) -> dict[str, KeySet | None]:
        """Default-purpose, period-less keys for tokens (the simple one-key-per-subject case)."""
        return self.keys_for(tokens, create)

    def has_subject(self, subject: object) -> bool:
        tok = self.token(subject)
        return self.db.execute("SELECT 1 FROM subject_keys WHERE token = ? LIMIT 1", (tok,)).fetchone() is not None

    def is_shredded(self, subject: object, purpose: str | None = None) -> bool:
        tok = self.token(subject)
        keys = [tok] if purpose is None else [tok, f"{tok}#{purpose}"]
        return bool(self._in("SELECT 1 FROM tombstones WHERE key IN ({})", keys))

    def token_is_shredded(self, token: str) -> bool:
        return self.db.execute("SELECT 1 FROM tombstones WHERE key = ?", (token,)).fetchone() is not None

    def subject_keys(self, tokens: Iterable[str], purpose: str | None = None) -> list[tuple[str, str, str]]:
        """(key_id, purpose, period) of the live keys of ``tokens``."""
        toks = list(dict.fromkeys(tokens))
        rows = self._in("SELECT key_id, purpose, period FROM subject_keys WHERE token IN ({})", toks)
        return [r for r in rows if purpose is None or r[1] == purpose]

    # -- legal holds ---------------------------------------------------------------------------
    def hold(self, subjects: Iterable[object], reason: str = "", actor: str | None = None) -> int:
        """Place subjects under legal hold: they can't be shredded and their keys don't expire."""
        n = 0
        with self._tx():
            for s in subjects:
                n += self.db.execute(
                    "INSERT OR REPLACE INTO holds VALUES (?, ?, ?, ?)", (self.token(s), reason, time.time(), actor)
                ).rowcount
        return n

    def release(self, subjects: Iterable[object]) -> int:
        """Lift legal holds. Retention expiry that was postponed by the hold applies immediately."""
        toks = [self.token(s) for s in subjects]
        with self._tx():
            n = sum(self.db.execute("DELETE FROM holds WHERE token = ?", (t,)).rowcount for t in toks)
        self._apply_expiry(tokens=toks)
        return n

    def holds(self) -> list[dict]:
        rows = self.db.execute("SELECT token, reason, placed_at, actor FROM holds ORDER BY placed_at")
        return [{"token": t, "reason": r, "placed_at": p, "actor": a} for t, r, p, a in rows]

    def is_held(self, subject: object) -> bool:
        return bool(self.held_tokens([self.token(subject)]))

    # -- crypto-shredding ----------------------------------------------------------------------
    def shred(self, subjects: Iterable[object], reason: str = "", purpose: str | None = None) -> ShredResult:
        """Destroy the keys of ``subjects`` (all of them, or one ``purpose``). Irreversible."""
        return self.shred_tokens([self.token(s) for s in subjects], reason, purpose)

    def shred_tokens(self, tokens: Iterable[str], reason: str = "", purpose: str | None = None) -> ShredResult:
        tokens = list(dict.fromkeys(tokens))
        res = ShredResult(len(tokens), 0, 0, 0, purpose=purpose)
        held = self.held_tokens(tokens)
        now = time.time()
        with self._tx():
            for tok in tokens:
                if tok in held:
                    res.held += 1
                    res.held_tokens.append(tok)
                    continue
                stone = tok if purpose is None else f"{tok}#{purpose}"
                if purpose is None:
                    n = self.db.execute("DELETE FROM subject_keys WHERE token = ?", (tok,)).rowcount
                else:
                    n = self.db.execute(
                        "DELETE FROM subject_keys WHERE token = ? AND purpose = ?", (tok, purpose)
                    ).rowcount
                already = self.db.execute("SELECT 1 FROM tombstones WHERE key IN (?, ?)", (tok, stone)).fetchone()
                if n:
                    res.shredded += 1
                    res.keys_destroyed += n
                elif already:
                    res.already_shredded += 1
                else:
                    res.unknown += 1  # never had a key: still record it, so a key is never created later
                self.db.execute("INSERT OR IGNORE INTO tombstones VALUES (?, ?, ?)", (stone, now, reason))
                for k in [k for k in self._cache if parse_key_id(k)[0] == tok]:
                    if purpose is None or parse_key_id(k)[1] == purpose:
                        self._cache.pop(k)
        # Rebuild the file so freed pages holding the wrapped keys are gone, not just marked free.
        self.db.execute("VACUUM")
        return res

    # -- retention expiry ----------------------------------------------------------------------
    def expire(self, before: str, purpose: str | None = None, reason: str = "") -> ExpireResult:
        """Destroy every key for periods earlier than ``before`` (e.g. ``"2019-12"``), for all subjects not
        under legal hold. Later data that arrives for an expired period is never given a key."""
        k = "expired_before" if purpose is None else f"expired_before#{purpose}"
        cur = self._meta(k) or ""
        if before > cur:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (k, before))
        destroyed, kept = self._apply_expiry()
        return ExpireResult(before, purpose, destroyed, kept)

    def _apply_expiry(self, tokens: list[str] | None = None) -> tuple[int, int]:
        rows = self.db.execute("SELECT k, v FROM meta WHERE k LIKE 'expired_before%'").fetchall()
        if not rows:
            return 0, 0
        cut_all = dict(rows).get("expired_before", "")
        held = {r[0] for r in self.db.execute("SELECT token FROM holds")}
        q = "SELECT key_id, token, purpose, period FROM subject_keys WHERE period != ''"
        cand = (
            self.db.execute(q).fetchall()
            if tokens is None
            else self._in(
                "SELECT key_id, token, purpose, period FROM subject_keys WHERE period != '' AND token IN ({})", tokens
            )
        )
        cuts = dict(rows)
        doomed, kept = [], 0
        for kid, tok, pur, per in cand:
            cut = max(cut_all, cuts.get(f"expired_before#{pur}", ""))
            if per < cut:
                if tok in held:
                    kept += 1
                else:
                    doomed.append(kid)
        if doomed:
            with self._tx():
                for kid in doomed:
                    self.db.execute("DELETE FROM subject_keys WHERE key_id = ?", (kid,))
                    self._cache.pop(kid, None)
            self.db.execute("VACUUM")
        return len(doomed), kept

    # -- shred log -----------------------------------------------------------------------------
    def tombstones(self) -> list[dict]:
        rows = self.db.execute("SELECT key, shredded_at, reason FROM tombstones ORDER BY shredded_at")
        return [{"key": k, "shredded_at": s, "reason": r} for k, s, r in rows]

    def export_tombstones(self, path: str | os.PathLike) -> int:
        """Write the shred log (tokens only, no keys or subject ids) and expiry cutoffs to JSON Lines. Keep
        it with your backups: after restoring an older keystore, :meth:`apply_tombstones` erases everything
        erased since."""
        rows = self.tombstones()
        expiry = self.db.execute("SELECT k, v FROM meta WHERE k LIKE 'expired_before%'").fetchall()
        with open(path, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
            for k, v in expiry:
                f.write(json.dumps({"expiry": k, "before": v}) + "\n")
        return len(rows) + len(expiry)

    def apply_tombstones(self, path: str | os.PathLike) -> ShredResult:
        total = ShredResult(0, 0, 0, 0)
        for line in open(path):
            if not line.strip():
                continue
            rec = json.loads(line)
            if "expiry" in rec:
                k, v = rec["expiry"], rec["before"]
                if v > (self._meta(k) or ""):
                    self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (k, v))
                continue
            tok, pur, _ = parse_key_id(rec.get("key") or rec["token"])
            r = self.shred_tokens([tok], "re-applied from shred log", None if "#" not in rec.get("key", "") else pur)
            for f in ("requested", "shredded", "already_shredded", "unknown", "held", "keys_destroyed"):
                setattr(total, f, getattr(total, f) + getattr(r, f))
        self._apply_expiry()
        return total

    # -- master key rotation -------------------------------------------------------------------
    def rotate_master(self, new_master: MasterKeys | None = None) -> RotationResult:
        """Re-wrap every data key under a new master key version. Encrypted data is not touched."""
        start = time.time()
        if new_master is None:
            self.master.add_version()
        else:
            self.master = new_master
        old = sorted(
            {
                r[0]
                for r in self.db.execute(
                    "SELECT kek_version FROM subject_keys UNION SELECT kek_version FROM scoped_keys"
                )
            }
            - {self.master.active}
        )
        n = 0
        with self._tx():
            for table, col in (("subject_keys", "key_id"), ("scoped_keys", "name")):
                rows = self.db.execute(
                    f"SELECT {col}, kek_version, wrapped FROM {table} WHERE kek_version != ?", (self.master.active,)
                ).fetchall()
                for ident, ver, wrapped in rows:
                    aad = self._aad(ident) if table == "subject_keys" else b"fincrypt/scoped/" + ident.encode()
                    dek = self.master.unwrap(ver, wrapped, aad)
                    nv, nw = self.master.wrap(dek, aad)
                    self.db.execute(f"UPDATE {table} SET kek_version = ?, wrapped = ? WHERE {col} = ?", (nv, nw, ident))
                    n += 1
        self.db.execute("VACUUM")
        return RotationResult(n, old, self.master.active, time.time() - start)

    # -- info ----------------------------------------------------------------------------------
    def stats(self) -> dict:
        q = self.db.execute
        return {
            "subjects": q("SELECT COUNT(DISTINCT token) FROM subject_keys").fetchone()[0],
            "keys": q("SELECT COUNT(*) FROM subject_keys").fetchone()[0],
            "shredded": q("SELECT COUNT(*) FROM tombstones").fetchone()[0],
            "on_legal_hold": q("SELECT COUNT(*) FROM holds").fetchone()[0],
            "expiry": dict(q("SELECT k, v FROM meta WHERE k LIKE 'expired_before%'").fetchall()),
            "scoped_keys": q("SELECT COUNT(*) FROM scoped_keys").fetchone()[0],
            "master_versions_in_use": [
                r[0]
                for r in q(
                    "SELECT DISTINCT kek_version FROM subject_keys UNION SELECT DISTINCT kek_version FROM scoped_keys"
                )
            ],
            "active_master_version": self.master.active,
        }
