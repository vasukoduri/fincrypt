"""Encrypt and decrypt whole tables: pandas, polars, PyArrow, lists of dicts or dicts of lists.

Every encrypted row carries a ``_fincrypt`` marker listing the columns already encrypted in it, so running
``encrypt`` again (a rerun, or after adding a column to the policy) only encrypts what isn't yet.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import math
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import audit
from .cipher import FieldCipher
from .errors import FincryptError, IntegrityError, PolicyError, Shredded
from .keystore import ExpireResult, KeySet, Keystore, MasterKeys, RotationResult, ShredResult, make_key_id
from .policy import Policy, Role

GLOBAL_SUBJECT = "__global__"
MARKER = "_fincrypt"
MARKER_VERSION = "1"
DEFAULT_REGION = "default"


# --------------------------------------------------------------------------------------------
# table adapters
# --------------------------------------------------------------------------------------------
def _kind(data) -> str:
    mod = type(data).__module__
    name = type(data).__name__
    if mod.startswith("pandas") and name == "DataFrame":
        return "pandas"
    if mod.startswith("polars") and name == "DataFrame":
        return "polars"
    if mod.startswith("pyarrow") and name == "Table":
        return "arrow"
    if isinstance(data, list):
        return "rows"
    if isinstance(data, dict):
        return "columns"
    raise TypeError(
        f"unsupported data type {type(data).__name__}; use a pandas, polars or PyArrow table, "
        "a list of dicts, or a dict of lists"
    )


def _to_columns(data, kind: str) -> tuple[dict[str, list], dict]:
    if kind == "pandas":
        cols = {str(c): data[c].tolist() for c in data.columns}
        return cols, {"index": data.index, "order": [str(c) for c in data.columns]}
    if kind == "polars":
        return data.to_dict(as_series=False), {}
    if kind == "arrow":
        return data.to_pydict(), {}
    if kind == "rows":
        names: dict[str, None] = {}
        for r in data:
            names.update(dict.fromkeys(r))
        return {n: [r.get(n) for r in data] for n in names}, {}
    return {k: list(v) for k, v in data.items()}, {}


def _from_columns(cols: dict[str, list], kind: str, meta: dict, keep: list[int] | None):
    if keep is not None:
        cols = {k: [v[i] for i in keep] for k, v in cols.items()}
    if kind == "pandas":
        import pandas as pd

        index = meta["index"] if keep is None else meta["index"][keep]
        order = [c for c in meta["order"] if c in cols] + [c for c in cols if c not in meta["order"]]
        return pd.DataFrame({c: cols[c] for c in order}, index=index)
    if kind == "polars":
        import polars as pl

        return pl.DataFrame(cols, strict=False)
    if kind == "arrow":
        import pyarrow as pa

        return pa.table(cols)
    if kind == "rows":
        n = len(next(iter(cols.values()), []))
        return [{k: cols[k][i] for k in cols} for i in range(n)]
    return cols


def _missing(v) -> bool:
    if v is None:
        return True
    if isinstance(v, float) and math.isnan(v):
        return True
    return type(v).__name__ in ("NAType", "NaTType")


def _parse_marker(v) -> set[str] | None:
    if _missing(v) or not isinstance(v, str) or not v.startswith(MARKER_VERSION + ":"):
        return None
    body = v[len(MARKER_VERSION) + 1 :]
    return set(body.split(",")) if body else set()


def _marker(cols: set[str]) -> str:
    return MARKER_VERSION + ":" + ",".join(sorted(cols))


# --------------------------------------------------------------------------------------------
# results
# --------------------------------------------------------------------------------------------
@dataclass
class Stats:
    rows: int = 0
    subjects: int = 0
    new_keys: int = 0
    already_encrypted_values: int = 0
    shredded_rows: int = 0
    unreadable_values: int = 0
    dropped_rows: int = 0
    randomized_fallbacks: int = 0
    undated_rows: int = 0
    columns: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)

    def add(self, other: Stats) -> None:
        for f in (
            "rows", "subjects", "new_keys", "already_encrypted_values", "shredded_rows", "unreadable_values",
            "dropped_rows", "randomized_fallbacks", "undated_rows",
        ):  # fmt: skip
            setattr(self, f, getattr(self, f) + getattr(other, f))
        self.columns = sorted(set(self.columns) | set(other.columns))


@dataclass
class ShredReport:
    subjects: int
    rows_found: int
    rows_still_decryptable: int
    erased_columns: list[str]
    global_columns_still_readable: list[str]
    other_columns_in_clear: list[str]
    purpose: str | None = None

    @property
    def ok(self) -> bool:
        return self.rows_still_decryptable == 0

    def as_dict(self) -> dict:
        return {**asdict(self), "ok": self.ok}


@dataclass
class ImpactReport:
    subjects: int
    purpose: str | None
    rows_by_source: dict[str, int]
    keys_to_destroy: int
    keys_by_purpose: dict[str, int]
    held: int
    already_shredded: int
    unknown: int
    columns_erased: list[str]
    columns_not_erased: list[str]

    def as_dict(self) -> dict:
        return asdict(self)


def _view(v, view: str):
    if v is None or view == "full":
        return v
    if view == "hide":
        return None
    if view == "mask":
        return "****"
    if view == "last4":
        digits = [ch for ch in str(v) if ch.isalnum()]
        return "****" + "".join(digits[-4:]) if len(digits) > 4 else "****"
    return v


# --------------------------------------------------------------------------------------------
# the main object
# --------------------------------------------------------------------------------------------
class Fincrypt:
    """Field-level encryption with per-subject keys and crypto-shredding.

    ``keystore`` is one :class:`Keystore`, or a dict of region name to keystore when the policy sets
    ``residency`` (each customer's keys then stay in their region's keystore).

    >>> fc = Fincrypt("policy.yaml", Keystore.open("keys.db", "master.json"))   # doctest: +SKIP
    >>> safe = fc.encrypt(df)                                                     # doctest: +SKIP
    >>> fc.shred(["CUST-1042"], reason="GDPR erasure #881")                       # doctest: +SKIP
    """

    def __init__(
        self,
        policy: Policy | dict | str | os.PathLike,
        keystore: Keystore | dict[str, Keystore],
        audit_path: str | None = None,
    ):
        self.policy = Policy.load(policy)
        if isinstance(keystore, dict):
            if not keystore:
                raise PolicyError("no keystores given")
            self.keystores = dict(keystore)
        else:
            self.keystores = {DEFAULT_REGION: keystore}
        res = self.policy.residency
        if res and set(self.keystores) == {DEFAULT_REGION}:
            raise PolicyError("the policy sets residency: pass a dict of region -> Keystore (or use Fincrypt.open)")
        if not res and len(self.keystores) > 1:
            raise PolicyError("several keystores given, but the policy has no residency section")
        primary = res.default if res and res.default else DEFAULT_REGION
        self.keystore = self.keystores.get(primary) or next(iter(self.keystores.values()))
        self.audit_path = audit_path or self.policy.audit_path
        self.ciphers: dict[str, FieldCipher] = {n: r.cipher() for n, r in self.policy.columns.items()}
        self.last_stats = Stats()
        self._subject_cipher = FieldCipher(self.policy.subject_column, "deterministic")

    @classmethod
    def open(cls, policy: str | os.PathLike, keystore=None, master=None, audit_path: str | None = None) -> Fincrypt:
        """Open from a policy file. With ``residency``, the keystores listed in the policy are opened
        (paths relative to the policy file); otherwise ``keystore`` and ``master``."""
        pol = Policy.load(policy)
        base = Path(policy).resolve().parent if isinstance(policy, (str, os.PathLike)) else Path(".")
        if pol.residency and pol.residency.keystores:
            stores = {}
            for region, spec in pol.residency.keystores.items():
                mp = base / spec["master"] if spec.get("master") else None
                stores[region] = Keystore.open(base / spec["keystore"], mp)
            return cls(pol, stores, audit_path)
        return cls(pol, Keystore.open(keystore, master), audit_path)

    # -- routing -------------------------------------------------------------------------------
    def _region(self, cols: dict[str, list], i: int) -> str:
        res = self.policy.residency
        if not res:
            return DEFAULT_REGION
        if res.column not in cols:
            raise PolicyError(f"residency column `{res.column}` is not in the data")
        region = res.region(cols[res.column][i])
        if region not in self.keystores:
            raise PolicyError(f"no keystore for region {region!r}")
        return region

    def _period(self, cols: dict[str, list], i: int) -> str:
        ret = self.policy.retention
        if not ret:
            return ""
        if ret.date_column not in cols:
            raise PolicyError(f"retention date column `{ret.date_column}` is not in the data")
        return ret.period(cols[ret.date_column][i]) or ""

    def _route(self, cols: dict[str, list], marks: list[set[str] | None]):
        """Per row: region, token (None without a subject id), period, and the subject id in clear if known."""
        mode = self.policy.subject_mode
        regions, toks, periods, plain = [], [], [], []
        for i, v in enumerate(cols[self.policy.subject_column]):
            region = self._region(cols, i)
            ks = self.keystores[region]
            regions.append(region)
            periods.append(self._period(cols, i))
            if _missing(v):
                toks.append(None)
                plain.append(None)
            elif mode == "tokenize" and (marks[i] is not None or str(v).startswith("sub_")):
                toks.append(str(v))
                plain.append(None)
            elif mode == "encrypt" and str(v).startswith("fc1d:"):
                p = self._subject_cipher.decrypt(ks.scoped_keys("subject"), v)
                toks.append(ks.token(p))
                plain.append(p)
            else:
                toks.append(ks.token(v))
                plain.append(v)
        return regions, toks, periods, plain

    def _key_id(self, col: str, tok: str | None, period: str) -> str | None:
        rule = self.policy.columns[col]
        if rule.scope == "global" or tok is None:
            return None
        return make_key_id(tok, rule.purpose, period)

    def _kset(self, region: str, col: str, tok: str | None, period: str, keys: dict) -> KeySet | None:
        ks = self.keystores[region]
        if self.policy.columns[col].scope == "global":
            return ks.scoped_keys(col)
        if tok is None:
            return ks.scoped_keys(GLOBAL_SUBJECT)
        return keys[(region, self._key_id(col, tok, period))]

    def _fetch(self, wanted: dict[str, set[str]], create: bool) -> dict[tuple[str, str], KeySet | None]:
        out = {}
        for region, ids in wanted.items():
            got = self.keystores[region].keys_for(sorted(ids), create=create)
            out.update({(region, k): v for k, v in got.items()})
        return out

    def _check(self, cols: dict[str, list]) -> list[str]:
        if self.policy.subject_column not in cols:
            raise PolicyError(f"subject column `{self.policy.subject_column}` is not in the data")
        return [c for c in self.ciphers if c in cols]

    def _count_keys(self) -> int:
        return sum(ks.db.execute("SELECT COUNT(*) FROM subject_keys").fetchone()[0] for ks in self.keystores.values())

    # -- encrypt -------------------------------------------------------------------------------
    def encrypt(self, data):
        """Encrypt the policy's columns. Returns the same kind of table, with a ``_fincrypt`` column marking
        what is encrypted. Values already encrypted are left alone, so reruns are safe."""
        kind = _kind(data)
        cols, meta = _to_columns(data, kind)
        present = self._check(cols)
        sc = self.policy.subject_column
        n = len(cols[sc])
        marks = [_parse_marker(v) for v in cols.get(MARKER, [None] * n)]
        regions, toks, periods, _plain = self._route(cols, marks)
        st = Stats(rows=n, columns=present)
        if self.policy.retention:
            st.undated_rows = sum(1 for p in periods if not p)

        missing = [i for i, t in enumerate(toks) if t is None]
        if missing and self.policy.on_missing_subject == "error":
            raise PolicyError(
                f"{len(missing)} row(s) have no `{sc}` (first at row {missing[0]}); "
                "set on_missing_subject: global to encrypt them with a column-wide key instead"
            )
        # rows of subjects shredded as a whole follow on_shredded
        dead_rows: set[int] = set()
        by_region: dict[str, set[str]] = {}
        for i, t in enumerate(toks):
            if t is not None:
                by_region.setdefault(regions[i], set()).add(t)
        for region, ts in by_region.items():
            gone = {
                r[0] for r in self.keystores[region]._in("SELECT key FROM tombstones WHERE key IN ({})", sorted(ts))
            }
            dead_rows.update(i for i, t in enumerate(toks) if t in gone and regions[i] == region)
        if dead_rows and self.policy.on_shredded == "error":
            raise Shredded(
                f"{len(dead_rows)} row(s) belong to subject(s) that were shredded (first at row {min(dead_rows)}); "
                "set on_shredded: drop or null to handle them"
            )
        st.shredded_rows = len(dead_rows)

        todo: list[tuple[int, str]] = []
        wanted: dict[str, set[str]] = {}
        for i in range(n):
            done = marks[i] or set()
            for c in present:
                if c in done:
                    st.already_encrypted_values += 0 if _missing(cols[c][i]) else 1
                    continue
                todo.append((i, c))
                if i in dead_rows or _missing(cols[c][i]):
                    continue
                kid = self._key_id(c, toks[i], periods[i])
                if kid:
                    wanted.setdefault(regions[i], set()).add(kid)
        st.subjects = len({(regions[i], t) for i, t in enumerate(toks) if t})
        before = self._count_keys()
        keys = self._fetch(wanted, create=True)
        st.new_keys = self._count_keys() - before

        new_cols = {c: list(cols[c]) for c in present}
        for i, c in todo:
            v = cols[c][i]
            if _missing(v) or i in dead_rows:
                new_cols[c][i] = None
                continue
            kset = self._kset(regions[i], c, toks[i], periods[i], keys)
            if kset is None:  # this purpose was erased or this period expired: never store new data for it
                new_cols[c][i] = None
                st.unreadable_values += 1
                continue
            e = self.ciphers[c].encrypt(kset, v, self.policy.on_invalid)
            if self.policy.columns[c].mode == "fpe" and isinstance(e, str) and e.startswith("fc1r:"):
                st.randomized_fallbacks += 1
            new_cols[c][i] = e
        cols.update(new_cols)

        stored = list(cols[sc])
        for i, v in enumerate(stored):
            if marks[i] is not None or _missing(v) or toks[i] is None:
                continue
            if self.policy.subject_mode == "tokenize":
                stored[i] = toks[i]
            elif self.policy.subject_mode == "encrypt":
                stored[i] = self._subject_cipher.encrypt(self.keystores[regions[i]].scoped_keys("subject"), v)
        cols[sc] = stored
        cols[MARKER] = [_marker((marks[i] or set()) | set(present)) for i in range(n)]
        keep = None
        if dead_rows and self.policy.on_shredded == "drop":
            keep = [i for i in range(n) if i not in dead_rows]
            st.dropped_rows = len(dead_rows)
        self.last_stats = st
        return _from_columns(cols, kind, meta, keep)

    # -- decrypt -------------------------------------------------------------------------------
    def decrypt(
        self,
        data,
        role: str | None = None,
        actor: str | None = None,
        purpose: str | None = None,
        source: str | None = None,
        audit_event: bool = True,
    ):
        """Decrypt for ``role``. Values whose keys were destroyed come back as None. Every call is audited
        (pass ``audit_event=False`` and call :meth:`record_decrypt` yourself to log a batch once)."""
        r: Role = self.policy.role(role)
        kind = _kind(data)
        cols, meta = _to_columns(data, kind)
        present = self._check(cols)
        sc = self.policy.subject_column
        n = len(cols[sc])
        marks = [_parse_marker(v) for v in cols[MARKER]] if MARKER in cols else [set(present)] * n
        regions, toks, periods, plain = self._route(cols, marks)

        wanted: dict[str, set[str]] = {}
        for i in range(n):
            enc = marks[i] or set()
            for c in present:
                if c not in enc or _missing(cols[c][i]) or r.view(c) in ("hide", "ciphertext"):
                    continue
                kid = self._key_id(c, toks[i], periods[i])
                if kid:
                    wanted.setdefault(regions[i], set()).add(kid)
        keys = self._fetch(wanted, create=False)
        st = Stats(rows=n, columns=present)
        st.subjects = len({(regions[i], t) for i, t in enumerate(toks) if t})
        bad_rows: set[int] = set()
        for c in present:
            view = r.view(c)
            out = []
            for i, v in enumerate(cols[c]):
                if _missing(v):
                    out.append(None)
                elif view == "ciphertext":
                    out.append(v)
                elif view == "hide":
                    out.append(None)
                elif c not in (marks[i] or set()):  # a row never encrypted: apply the view to the clear value
                    out.append(_view(v, view))
                else:
                    kset = self._kset(regions[i], c, toks[i], periods[i], keys)
                    if kset is None:
                        out.append(None)
                        st.unreadable_values += 1
                        bad_rows.add(i)
                        continue
                    try:
                        out.append(_view(self.ciphers[c].decrypt(kset, v), view))
                    except IntegrityError as e:
                        raise IntegrityError(f"row {i}: {e}") from None
            cols[c] = out
        if self.policy.subject_mode == "encrypt":
            cols[sc] = [p if p is not None else v for p, v in zip(plain, cols[sc], strict=True)]
        cols.pop(MARKER, None)
        st.shredded_rows = len(bad_rows)
        self.last_stats = st
        if audit_event:
            self.record_decrypt(st, r, actor, purpose, source)
        return _from_columns(cols, kind, meta, None)

    def record_decrypt(self, st: Stats, role: Role | str | None, actor=None, purpose=None, source=None) -> None:
        r = role if isinstance(role, Role) else self.policy.role(role)
        audit.record(
            self.audit_path, "decrypt", actor=actor, role=r.name, purpose=purpose, source=source,
            rows=st.rows, subjects=st.subjects, unreadable_values=st.unreadable_values,
            columns={c: r.view(c) for c in st.columns}, policy=self.policy.fingerprint(),
        )  # fmt: skip

    # -- single records (Kafka and other streams) ----------------------------------------------
    def encrypt_record(self, record: dict) -> dict:
        return self.encrypt([record])[0]

    def decrypt_record(self, record: dict, role: str | None = None) -> dict:
        return self.decrypt([record], role=role, audit_event=False)[0]

    # -- legal holds ---------------------------------------------------------------------------
    def hold(self, subjects, reason: str = "", actor: str | None = None) -> int:
        """Place subjects under legal hold: they can't be shredded and their keys don't expire."""
        subjects = list(subjects)
        n = max(ks.hold(subjects, reason, actor) for ks in self.keystores.values())
        audit.record(self.audit_path, "hold", actor=actor, reason=reason, subjects=len(subjects))
        return n

    def release(self, subjects, actor: str | None = None, reason: str = "") -> int:
        """Lift legal holds; any retention expiry postponed by the hold applies immediately."""
        subjects = list(subjects)
        n = max(ks.release(subjects) for ks in self.keystores.values())
        audit.record(self.audit_path, "release_hold", actor=actor, reason=reason, subjects=len(subjects))
        return n

    def is_held(self, subject) -> bool:
        return any(ks.is_held(subject) for ks in self.keystores.values())

    # -- shredding -----------------------------------------------------------------------------
    def shred(self, subjects, reason: str = "", actor: str | None = None, purpose: str | None = None) -> ShredResult:
        """Destroy the keys of ``subjects`` (or only their ``purpose`` keys) in every keystore. Subjects under
        legal hold are skipped and reported in ``held``."""
        subjects = list(dict.fromkeys(subjects))
        if purpose is not None and purpose not in self.policy.purposes():
            raise PolicyError(f"unknown purpose {purpose!r}; the policy uses {', '.join(self.policy.purposes())}")
        held = [s for s in subjects if self.is_held(s)]
        todo = [s for s in subjects if s not in set(held)]
        res = ShredResult(len(subjects), 0, 0, 0, held=len(held), purpose=purpose,
                          held_tokens=[self.keystore.token(s) for s in held])  # fmt: skip
        status = dict.fromkeys(todo, "unknown")
        for ks in self.keystores.values():
            for s in todo:
                r = ks.shred_tokens([ks.token(s)], reason, purpose)
                res.keys_destroyed += r.keys_destroyed
                if r.shredded:
                    status[s] = "shredded"
                elif r.already_shredded and status[s] == "unknown":
                    status[s] = "already"
        res.shredded = sum(1 for v in status.values() if v == "shredded")
        res.already_shredded = sum(1 for v in status.values() if v == "already")
        res.unknown = sum(1 for v in status.values() if v == "unknown")
        audit.record(
            self.audit_path, "shred", actor=actor, reason=reason, purpose=purpose, requested=res.requested,
            shredded=res.shredded, already_shredded=res.already_shredded, unknown=res.unknown, held=res.held,
            keys_destroyed=res.keys_destroyed, tokens=[self.keystore.token(s) for s in subjects][:1000],
        )  # fmt: skip
        return res

    def expire(
        self, before: str | None = None, purpose: str | None = None, reason: str = "", actor: str | None = None
    ) -> ExpireResult:
        """Destroy keys of periods earlier than ``before`` (default: from the policy's ``retention.keep``),
        except for subjects under legal hold."""
        if not self.policy.retention:
            raise PolicyError("the policy has no retention section, so data has no periods to expire")
        before = before or self.policy.retention.cutoff()
        total = ExpireResult(before, purpose, 0, 0)
        for ks in self.keystores.values():
            r = ks.expire(before, purpose, reason)
            total.keys_destroyed += r.keys_destroyed
            total.held_keys_kept += r.held_keys_kept
        audit.record(
            self.audit_path, "expire", actor=actor, reason=reason, before=before, purpose=purpose,
            keys_destroyed=total.keys_destroyed, held_keys_kept=total.held_keys_kept,
        )  # fmt: skip
        return total

    def _subject_rows(self, data, subjects):
        cols, _ = _to_columns(data, _kind(data))
        present = self._check(cols)
        n = len(cols[self.policy.subject_column])
        marks = [_parse_marker(v) for v in cols[MARKER]] if MARKER in cols else [set(present)] * n
        regions, toks, periods, _ = self._route(cols, marks)
        wanted = {(region, ks.token(s)) for region, ks in self.keystores.items() for s in subjects}
        rows = [i for i in range(n) if toks[i] and (regions[i], toks[i]) in wanted]
        return cols, present, marks, regions, toks, periods, rows

    def verify_shred(self, data, subjects, purpose: str | None = None) -> ShredReport:
        """Prove that ``subjects``' rows in ``data`` can no longer be decrypted (all columns, or one purpose)."""
        subjects = list(subjects)
        cols, present, marks, regions, toks, periods, rows = self._subject_rows(data, subjects)
        erased = [
            c
            for c in present
            if self.policy.columns[c].scope == "subject" and purpose in (None, self.policy.columns[c].purpose)
        ]
        still = 0
        for i in rows:
            ks = self.keystores[regions[i]]
            for c in erased:
                v = cols[c][i]
                if _missing(v) or c not in (marks[i] or set()):
                    continue
                kid = self._key_id(c, toks[i], periods[i])
                try:
                    kset = ks.keys_for([kid], create=False)[kid]
                except FincryptError:
                    kset = None
                if kset is None:
                    continue
                try:
                    self.ciphers[c].decrypt(kset, v)
                    still += 1
                    break
                except FincryptError:
                    continue
        other = [c for c in cols if c not in self.policy.columns and c not in (self.policy.subject_column, MARKER)]
        return ShredReport(
            subjects=len(subjects), rows_found=len(rows), rows_still_decryptable=still, erased_columns=erased,
            global_columns_still_readable=[c for c in present if c not in erased], other_columns_in_clear=other,
            purpose=purpose,
        )  # fmt: skip

    def impact(self, sources: dict, subjects, purpose: str | None = None) -> ImpactReport:
        """Dry run: where ``subjects`` appear in ``sources`` (name -> table) and which keys a shred would
        destroy. Nothing is changed."""
        subjects = list(dict.fromkeys(subjects))
        erasable = [s for s in subjects if not self.is_held(s)]  # held subjects' rows won't change
        rows_by = {name: len(self._subject_rows(data, erasable)[-1]) for name, data in sources.items()}
        by_purpose: dict[str, int] = {}
        held = already = unknown = 0
        for s in subjects:
            if self.is_held(s):
                held += 1
                continue
            keys, shredded = [], False
            for ks in self.keystores.values():
                keys += ks.subject_keys([ks.token(s)], purpose)
                shredded = shredded or ks.is_shredded(s, purpose)
            for _, pur, _ in keys:
                by_purpose[pur] = by_purpose.get(pur, 0) + 1
            if not keys:
                already += shredded
                unknown += not shredded
        erased = [
            c for c, rule in self.policy.columns.items() if rule.scope == "subject" and purpose in (None, rule.purpose)
        ]
        return ImpactReport(
            subjects=len(subjects), purpose=purpose, rows_by_source=rows_by, keys_to_destroy=sum(by_purpose.values()),
            keys_by_purpose=by_purpose, held=held, already_shredded=already, unknown=unknown,
            columns_erased=erased, columns_not_erased=[c for c in self.policy.columns if c not in erased],
        )  # fmt: skip

    # -- erasure certificates ------------------------------------------------------------------
    def certificate(
        self,
        request_id: str,
        subjects,
        result: ShredResult,
        verifications: dict[str, ShredReport] | None = None,
        include_ids: bool = False,
        actor: str | None = None,
    ) -> dict:
        """A signed record of an erasure: what was destroyed, when, why, and the verification results.
        Subject ids are replaced by their tokens unless ``include_ids``."""
        subjects = list(subjects)
        vers = {k: v.as_dict() for k, v in (verifications or {}).items()}
        body = {
            "type": "fincrypt-erasure-certificate",
            "version": 1,
            "request_id": request_id,
            "issued_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "issued_by": actor or audit._actor(),
            "purpose": result.purpose or "all",
            "subjects": subjects if include_ids else [self.keystore.token(s) for s in subjects],
            "subject_ids_included": include_ids,
            "outcome": {
                "shredded": result.shredded,
                "already_shredded": result.already_shredded,
                "unknown": result.unknown,
                "held_not_erased": result.held,
                "keys_destroyed": result.keys_destroyed,
            },
            "verifications": vers,
            "all_verifications_passed": all(v["ok"] for v in vers.values()) if vers else None,
            "not_erased_columns": sorted({c for v in vers.values() for c in v["global_columns_still_readable"]}),
            "policy": self.policy.fingerprint(),
            "audit_anchor": audit._last_hash(Path(self.audit_path)) if self.audit_path else None,
        }
        body["signature"] = self._sign(body)
        audit.record(self.audit_path, "certificate", actor=actor, request_id=request_id, signature=body["signature"])
        return body

    def _sign(self, body: dict) -> str:
        payload = json.dumps({k: v for k, v in body.items() if k != "signature"}, sort_keys=True, separators=(",", ":"))
        return "hmac-sha256:" + hmac.new(self.keystore.signing_key(), payload.encode(), hashlib.sha256).hexdigest()

    def verify_certificate(self, cert: dict) -> bool:
        """True if the certificate was issued with this keystore and hasn't been changed."""
        return hmac.compare_digest(cert.get("signature", ""), self._sign(cert))

    # -- rotation ------------------------------------------------------------------------------
    def rotate_master(self, new_master: MasterKeys | None = None, actor: str | None = None):
        """Re-wrap every key under a new master key version. Returns a RotationResult, or a dict of them per
        region when there are several keystores."""
        out: dict[str, RotationResult] = {}
        for region, ks in self.keystores.items():
            out[region] = ks.rotate_master(new_master if len(self.keystores) == 1 else None)
            audit.record(
                self.audit_path, "rotate_master", actor=actor, region=region, rewrapped=out[region].rewrapped,
                old_versions=out[region].old_versions, new_version=out[region].new_version,
            )  # fmt: skip
        return next(iter(out.values())) if len(out) == 1 else out

    def stats(self) -> dict:
        return {region: ks.stats() for region, ks in self.keystores.items()}
