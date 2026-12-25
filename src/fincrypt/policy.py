"""Encryption policy: which column gets which mode, how subjects are identified, who sees what."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .cipher import MODES, FieldCipher
from .errors import PolicyError

VIEWS = ("full", "hide", "mask", "last4", "ciphertext")
SUBJECT_MODES = ("tokenize", "encrypt", "keep")

EXAMPLE = """\
# fincrypt policy
version: 1

subject:                      # whose data is in each row; each subject gets its own key
  column: customer_id
  mode: tokenize              # tokenize (one-way pseudonym) | encrypt (reversible) | keep (left as is)

columns:
  ssn:         {mode: fpe}                                        # 512-34-8876 -> 223-90-8732
  card_number: {mode: fpe, keep_first: 6, keep_last: 4, luhn: true}
  email:       {mode: deterministic}                              # same value, same ciphertext: joins work
  phone:       {mode: hmac}                                       # one-way token
  notes:       {mode: randomized}                                 # strongest; no equality leaks
  merchant_id: {mode: deterministic, scope: global}               # one column-wide key: joins across customers,
                                                                  # but NOT erased by shredding

  marketing_opt_in: {mode: randomized, purpose: marketing}        # own key per purpose: erase marketing
                                                                  # data alone, keep what the law requires

# retention:                  # optional: keys per period, so old data expires by destroying old keys
#   date_column: txn_date     # must stay unencrypted
#   granularity: month        # month | year
#   keep: 84                  # periods to keep (84 months = 7 years); `fincrypt expire` destroys older keys

# residency:                  # optional: keep each customer's keys in their region's keystore
#   column: country           # must stay unencrypted
#   regions: {EU: [DE, FR, IE, NL], US: [US]}
#   default: US
#   keystores:
#     EU: {keystore: keys-eu.db, master: master-eu.json}
#     US: {keystore: keys-us.db, master: master-us.json}

on_invalid: randomize         # fpe values that don't fit the format: randomize | error
on_shredded: error            # new rows for an already-shredded subject: error | drop | null
on_missing_subject: error     # rows with no subject id: error | global

roles:                        # what each role sees when decrypting
  fraud_analyst:
    default: hide             # full | hide | mask | last4 | ciphertext
    columns: {card_number: last4, email: full, merchant_id: full}
  support:
    default: mask
    columns: {email: full}
  data_scientist:
    default: ciphertext       # train on deterministic ciphertexts without seeing raw values
  admin:
    default: full

audit:
  path: fincrypt-audit.jsonl  # every decrypt, shred and rotation is logged here (hash-chained)
"""


@dataclass
class ColumnRule:
    name: str
    mode: str
    scope: str = "subject"  # subject (shreddable) | global (column-wide key)
    keep_first: int = 0
    keep_last: int = 0
    luhn: bool = False
    purpose: str = "default"

    def cipher(self) -> FieldCipher:
        return FieldCipher(self.name, self.mode, self.keep_first, self.keep_last, self.luhn)


@dataclass
class Retention:
    date_column: str
    granularity: str = "month"
    keep: int | None = None

    def period(self, value) -> str | None:
        """'2026-12' (month) or '2026' (year) for a date, datetime or ISO date string; None if missing."""
        import datetime as dt

        if value is None or (isinstance(value, float) and value != value):
            return None
        if isinstance(value, (dt.date, dt.datetime)):
            y, m = value.year, value.month
        else:
            s = str(value).strip()
            if len(s) < 7 or not (s[:4].isdigit() and s[4] in "-/" and s[5:7].isdigit()):
                raise PolicyError(f"retention date `{self.date_column}` value {s!r} is not an ISO date (YYYY-MM-DD)")
            y, m = int(s[:4]), int(s[5:7])
        return f"{y:04d}" if self.granularity == "year" else f"{y:04d}-{m:02d}"

    def cutoff(self, today=None) -> str:
        """The first period still kept, given ``keep``."""
        import datetime as dt

        if not self.keep:
            raise PolicyError("retention.keep is not set; pass an explicit cutoff instead")
        t = today or dt.date.today()
        if self.granularity == "year":
            return f"{t.year - self.keep + 1:04d}"
        idx = t.year * 12 + (t.month - 1) - (self.keep - 1)
        return f"{idx // 12:04d}-{idx % 12 + 1:02d}"


@dataclass
class Residency:
    column: str
    default: str | None = None
    regions: dict[str, list[str]] = field(default_factory=dict)  # region -> values of `column` that map to it
    keystores: dict[str, dict] = field(default_factory=dict)  # region -> {keystore: path, master: path}

    def region(self, value) -> str:
        if value is not None:
            v = str(value)
            for region, values in self.regions.items():
                if v == region or v in values:
                    return region
            if v in self.keystores:
                return v
        if self.default:
            return self.default
        raise PolicyError(f"no region for {self.column} = {value!r} and no residency.default")


@dataclass
class Role:
    name: str
    default: str = "hide"
    columns: dict[str, str] = field(default_factory=dict)

    def view(self, column: str) -> str:
        return self.columns.get(column, self.default)


@dataclass
class Policy:
    subject_column: str
    subject_mode: str = "tokenize"
    columns: dict[str, ColumnRule] = field(default_factory=dict)
    roles: dict[str, Role] = field(default_factory=dict)
    on_invalid: str = "randomize"
    on_shredded: str = "error"
    on_missing_subject: str = "error"
    audit_path: str | None = None
    source: str = ""
    retention: Retention | None = None
    residency: Residency | None = None

    # -- loading -------------------------------------------------------------------------------
    @classmethod
    def from_dict(cls, d: dict, source: str = "") -> Policy:
        if not isinstance(d, dict):
            raise PolicyError("policy must be a mapping")
        subj = d.get("subject")
        if isinstance(subj, str):
            subj = {"column": subj}
        if not subj or not subj.get("column"):
            raise PolicyError("policy needs `subject: {column: <subject id column>}`")
        mode = subj.get("mode", "tokenize")
        if mode not in SUBJECT_MODES:
            raise PolicyError(f"subject.mode must be one of {', '.join(SUBJECT_MODES)}")
        cols = {}
        for name, spec in (d.get("columns") or {}).items():
            spec = {"mode": spec} if isinstance(spec, str) else dict(spec or {})
            m = spec.pop("mode", None)
            if m not in MODES:
                raise PolicyError(f"column `{name}`: mode must be one of {', '.join(MODES)}")
            scope = spec.pop("scope", "subject")
            purpose = str(spec.pop("purpose", "default"))
            if not purpose.replace("_", "").replace("-", "").isalnum():
                raise PolicyError(f"column `{name}`: purpose must be letters, digits, - or _")
            if scope not in ("subject", "global"):
                raise PolicyError(f"column `{name}`: scope must be subject or global")
            rule = ColumnRule(
                name,
                m,
                scope,
                int(spec.pop("keep_first", 0)),
                int(spec.pop("keep_last", 0)),
                bool(spec.pop("luhn", False)),
                purpose,
            )
            if scope == "global" and purpose != "default":
                raise PolicyError(f"column `{name}`: purpose only applies to subject-scoped columns")
            if spec:
                raise PolicyError(f"column `{name}`: unknown option(s) {', '.join(spec)}")
            if m != "fpe" and (rule.keep_first or rule.keep_last or rule.luhn):
                raise PolicyError(f"column `{name}`: keep_first, keep_last and luhn only apply to fpe")
            if name == subj["column"]:
                raise PolicyError(f"`{name}` is the subject column; set subject.mode instead of a column rule")
            cols[name] = rule
        if not cols:
            raise PolicyError("policy has no columns to encrypt")
        roles = {}
        for rname, rspec in (d.get("roles") or {}).items():
            rspec = rspec or {}
            role = Role(rname, rspec.get("default", "hide"), dict(rspec.get("columns") or {}))
            for c, v in [("default", role.default), *role.columns.items()]:
                if v not in VIEWS:
                    raise PolicyError(f"role `{rname}`: view for {c} must be one of {', '.join(VIEWS)}")
            roles[rname] = role
        p = cls(
            subj["column"],
            mode,
            cols,
            roles,
            d.get("on_invalid", "randomize"),
            d.get("on_shredded", "error"),
            d.get("on_missing_subject", "error"),
            (d.get("audit") or {}).get("path"),
            source,
        )
        ret = d.get("retention")
        if ret:
            if not ret.get("date_column"):
                raise PolicyError("retention needs date_column")
            if ret.get("granularity", "month") not in ("month", "year"):
                raise PolicyError("retention.granularity must be month or year")
            if ret["date_column"] in cols:
                raise PolicyError("the retention date_column must stay unencrypted (it picks the key)")
            p.retention = Retention(ret["date_column"], ret.get("granularity", "month"), ret.get("keep"))
        res = d.get("residency")
        if res:
            if not res.get("column"):
                raise PolicyError("residency needs column")
            if res["column"] in cols:
                raise PolicyError("the residency column must stay unencrypted (it picks the keystore)")
            p.residency = Residency(
                res["column"],
                res.get("default"),
                {k: [str(x) for x in (v or [])] for k, v in (res.get("regions") or {}).items()},
                dict(res.get("keystores") or {}),
            )
        for attr, allowed in (
            ("on_invalid", ("randomize", "error")),
            ("on_shredded", ("error", "drop", "null")),
            ("on_missing_subject", ("error", "global")),
        ):
            if getattr(p, attr) not in allowed:
                raise PolicyError(f"{attr} must be one of {', '.join(allowed)}")
        return p

    @classmethod
    def from_yaml(cls, path: str | os.PathLike) -> Policy:
        import yaml

        text = Path(path).read_text()
        return cls.from_dict(yaml.safe_load(text), source=str(path))

    @classmethod
    def load(cls, policy: Policy | dict | str | os.PathLike) -> Policy:
        if isinstance(policy, Policy):
            return policy
        if isinstance(policy, dict):
            return cls.from_dict(policy)
        return cls.from_yaml(policy)

    # -- helpers -------------------------------------------------------------------------------
    def fingerprint(self) -> str:
        body = json.dumps(
            {
                "subject": [self.subject_column, self.subject_mode],
                "columns": {
                    n: [r.mode, r.scope, r.keep_first, r.keep_last, r.luhn, r.purpose] for n, r in self.columns.items()
                },
                "retention": [self.retention.date_column, self.retention.granularity] if self.retention else None,
            },
            sort_keys=True,
        )
        return hashlib.sha256(body.encode()).hexdigest()[:16]

    def role(self, name: str | None) -> Role:
        if name is None:
            if self.roles:
                raise PolicyError(f"this policy defines roles; pass role= one of {', '.join(self.roles)}")
            return Role("default", "full")
        if name not in self.roles:
            raise PolicyError(f"unknown role {name!r}; the policy defines {', '.join(self.roles) or 'no roles'}")
        return self.roles[name]

    def shreddable_columns(self) -> list[str]:
        return [n for n, r in self.columns.items() if r.scope == "subject"]

    def purposes(self) -> list[str]:
        return sorted({r.purpose for r in self.columns.values() if r.scope == "subject"})

    def global_columns(self) -> list[str]:
        return [n for n, r in self.columns.items() if r.scope == "global"]
