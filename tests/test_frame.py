import json

import pandas as pd
import polars as pl
import pyarrow as pa
import pytest

from fincrypt import Fincrypt, PolicyError, Shredded, luhn_valid, verify_audit_log


def _plain(rows):
    return {(r["customer_id"], r["ssn"], r["card"], r["email"], r["notes"], r["merchant"]) for r in rows}


@pytest.mark.parametrize("kind", ["rows", "columns", "pandas", "polars", "arrow"])
def test_roundtrip_every_table_kind(fc, rows, kind):
    data = {
        "rows": rows,
        "columns": {k: [r[k] for r in rows] for k in rows[0]},
        "pandas": pd.DataFrame(rows),
        "polars": pl.DataFrame(rows),
        "arrow": pa.Table.from_pylist(rows),
    }[kind]
    enc = fc.encrypt(data)
    assert type(enc) is type(data)
    dec = fc.decrypt(enc, role="admin")
    as_rows = {
        "rows": lambda d: d,
        "columns": lambda d: [dict(zip(d, v, strict=True)) for v in zip(*d.values(), strict=True)],
        "pandas": lambda d: d.astype(object).where(d.notna(), None).to_dict("records"),
        "polars": lambda d: d.to_dicts(),
        "arrow": lambda d: d.to_pylist(),
    }[kind]
    out = as_rows(dec)
    for o, r in zip(out, rows, strict=True):
        assert o["ssn"] == r["ssn"] and o["card"] == r["card"] and o["email"] == r["email"]
        assert o["notes"] == r["notes"] and o["merchant"] == r["merchant"] and o["amount"] == r["amount"]


def test_encrypted_values_hide_plaintext(fc, rows):
    enc = fc.encrypt(rows)
    values = {v for r in enc for v in r.values()}
    for r in rows:
        for c in ("customer_id", "email", "notes", "phone", "ssn", "card"):
            if r[c] and r[c] != "N/A":
                assert r[c] not in values
    blob = json.dumps(enc)
    assert "a@x.com" not in blob and "late payer" not in blob and "302-555-0101" not in blob
    assert enc[0]["ssn"] != rows[0]["ssn"] and len(enc[0]["ssn"]) == 11
    assert luhn_valid(enc[0]["card"]) and enc[0]["card"][-4:] == "1111"
    assert enc[3]["ssn"].startswith("fc1r:")  # malformed "N/A" randomized, not left in clear
    assert enc[0]["email"] == enc[2]["email"]  # deterministic within a subject
    assert fc.last_stats.randomized_fallbacks == 1 and fc.last_stats.subjects == 3


def test_roles(fc, rows):
    enc = fc.encrypt(rows)
    a = fc.decrypt(enc, role="analyst")
    assert a[0]["ssn"] is None and a[0]["notes"] is None and a[0]["card"] == "****1111" and a[0]["email"] == "a@x.com"
    ds = fc.decrypt(enc, role="ds")
    assert ds[0]["ssn"] == enc[0]["ssn"] and ds[0]["email"] == enc[0]["email"]
    with pytest.raises(PolicyError):
        fc.decrypt(enc)
    with pytest.raises(PolicyError):
        fc.decrypt(enc, role="intern")


def test_shred_erases_only_that_subject(fc, rows):
    enc = fc.encrypt(rows)
    res = fc.shred(["C1"], reason="GDPR #1")
    assert res.shredded == 1
    dec = fc.decrypt(enc, role="admin")
    for i in (0, 2):
        assert all(dec[i][c] is None for c in ("ssn", "card", "email", "phone", "notes"))
        assert dec[i]["merchant"] is not None  # global scope: not erased, by design
    assert dec[1]["email"] == "b@x.com" and dec[3]["email"] == "c@x.com"
    assert fc.last_stats.shredded_rows == 2
    rep = fc.verify_shred(enc, ["C1"])
    assert rep.ok and rep.rows_found == 2 and rep.global_columns_still_readable == ["merchant"]
    assert rep.other_columns_in_clear == ["amount"]


def test_verify_shred_fails_before_shredding(fc, rows):
    enc = fc.encrypt(rows)
    rep = fc.verify_shred(enc, ["C1"])
    assert not rep.ok and rep.rows_still_decryptable == 2


def test_new_rows_for_shredded_subject(ks, rows, tmp_path, policy):
    POLICY = policy
    fc = Fincrypt(POLICY, ks)
    fc.encrypt(rows)
    fc.shred(["C1"])
    with pytest.raises(Shredded):
        fc.encrypt(rows)
    dropped = Fincrypt({**POLICY, "on_shredded": "drop"}, ks).encrypt(rows)
    assert len(dropped) == 2
    nulled = Fincrypt({**POLICY, "on_shredded": "null"}, ks).encrypt(rows)
    assert len(nulled) == 4 and nulled[0]["email"] is None and nulled[0]["amount"] == 10.5


def test_missing_subject(ks, rows, policy):
    POLICY = policy
    rows[1]["customer_id"] = None
    with pytest.raises(PolicyError):
        Fincrypt(POLICY, ks).encrypt(rows)
    fc = Fincrypt({**POLICY, "on_missing_subject": "global"}, ks)
    dec = fc.decrypt(fc.encrypt(rows), role="admin")
    assert dec[1]["email"] == "b@x.com"


@pytest.mark.parametrize("mode", ["tokenize", "encrypt", "keep"])
def test_subject_modes(ks, rows, mode, policy):
    POLICY = policy
    fc = Fincrypt({**POLICY, "subject": {"column": "customer_id", "mode": mode}}, ks)
    enc = fc.encrypt(rows)
    shown = {
        "tokenize": lambda v: v.startswith("sub_"),
        "encrypt": lambda v: v.startswith("fc1d:"),
        "keep": lambda v: v == "C1",
    }[mode]
    assert shown(enc[0]["customer_id"])
    assert enc[0]["customer_id"] == enc[2]["customer_id"]  # still joinable
    dec = fc.decrypt(enc, role="admin")
    assert dec[0]["email"] == "a@x.com"
    if mode != "tokenize":
        assert dec[0]["customer_id"] == "C1"
    fc.shred(["C1"])
    assert fc.decrypt(enc, role="admin")[0]["email"] is None


def test_pandas_nan_and_index(fc):
    df = pd.DataFrame(
        {
            "customer_id": ["C1", "C2"],
            "ssn": ["512-34-8876", float("nan")],
            "card": [None, None],
            "email": ["a@x.com", None],
            "phone": [None, None],
            "notes": [None, "x"],
            "merchant": ["M", "M"],
        },
        index=[10, 20],
    )
    enc = fc.encrypt(df)
    assert list(enc.index) == [10, 20] and enc["ssn"].isna().iloc[1]
    dec = fc.decrypt(enc, role="admin")
    assert dec.loc[10, "ssn"] == "512-34-8876" and dec.loc[20, "notes"] == "x"


def test_audit_chain_and_tamper_detection(fc, rows, tmp_path):
    enc = fc.encrypt(rows)
    fc.decrypt(enc, role="analyst", actor="vasu", purpose="fraud review")
    fc.shred(["C2"], reason="erasure #9")
    fc.rotate_master()
    log = tmp_path / "audit.jsonl"
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert [e["event"] for e in entries] == ["decrypt", "shred", "rotate_master"]
    assert entries[0]["actor"] == "vasu" and entries[0]["purpose"] == "fraud review" and entries[0]["rows"] == 4
    assert "C2" not in log.read_text()  # only pseudonymous tokens are logged
    assert verify_audit_log(log)[0]
    lines = log.read_text().splitlines()
    lines[0] = lines[0].replace('"rows":4', '"rows":1')
    log.write_text("\n".join(lines) + "\n")
    ok, msg = verify_audit_log(log)
    assert not ok and "line 1" in msg


def test_wrong_keystore_is_an_error(rows, tmp_path, policy):
    POLICY = policy
    from fincrypt import KeyNotFound, Keystore

    a = Fincrypt(POLICY, Keystore.create(tmp_path / "a.db", tmp_path / "ma.json"))
    b = Fincrypt(POLICY, Keystore.create(tmp_path / "b.db", tmp_path / "mb.json"))
    enc = a.encrypt(rows)
    with pytest.raises(KeyNotFound):
        b.decrypt(enc, role="admin")
