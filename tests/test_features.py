"""Idempotency, legal holds, certificates, purposes, retention, impact, streaming, Kafka, masking, KMS, residency."""

import base64
import json
import os
import secrets

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from fincrypt import Fincrypt, Keystore, PolicyError, luhn_valid, verify_audit_log
from fincrypt.cli import main
from fincrypt.frame import MARKER

BASE = {
    "subject": "customer_id",
    "columns": {
        "ssn": {"mode": "fpe"},
        "email": {"mode": "deterministic", "purpose": "marketing"},
        "notes": "randomized",
        "merchant": {"mode": "deterministic", "scope": "global"},
    },
}


def rows(n=12):
    out = []
    for i in range(n):
        c = f"C{i % 4}"
        out.append({
            "customer_id": c, "txn_date": f"{2022 + i % 3}-{1 + i % 12:02d}-15", "ssn": f"5{i % 4}2-34-887{i % 4}",
            "email": f"{c.lower()}@x.com", "notes": f"note {i}", "merchant": "M1", "amount": i,
        })  # fmt: skip
    return out


@pytest.fixture
def fc(tmp_path):
    ks = Keystore.create(tmp_path / "k.db", tmp_path / "m.json")
    return Fincrypt(BASE, ks, audit_path=str(tmp_path / "audit.jsonl"))


# 1. idempotent encryption ---------------------------------------------------------------------
def test_encrypt_twice_is_a_no_op(fc):
    enc = fc.encrypt(rows())
    again = fc.encrypt(enc)
    assert again == enc and fc.last_stats.already_encrypted_values == 12 * 4 and fc.last_stats.new_keys == 0
    assert enc[0][MARKER] == "1:email,merchant,notes,ssn"
    dec = fc.decrypt(again)
    assert MARKER not in dec[0] and dec[0]["ssn"] == rows()[0]["ssn"]


def test_adding_a_column_later_encrypts_only_that_column(tmp_path):
    ks = Keystore.create(tmp_path / "k.db", tmp_path / "m.json")
    v1 = Fincrypt({"subject": "customer_id", "columns": {"ssn": "fpe"}}, ks)
    enc1 = v1.encrypt(rows())
    assert enc1[0]["email"] == "c0@x.com"  # not in policy yet
    v2 = Fincrypt({"subject": "customer_id", "columns": {"ssn": "fpe", "email": "deterministic"}}, ks)
    enc2 = v2.encrypt(enc1)
    assert enc2[0]["ssn"] == enc1[0]["ssn"]  # not encrypted twice
    assert enc2[0]["email"].startswith("fc1d:") and enc2[0][MARKER] == "1:email,ssn"
    dec = v2.decrypt(enc2)
    assert dec[0]["ssn"] == rows()[0]["ssn"] and dec[0]["email"] == "c0@x.com"


def test_mixed_plain_and_encrypted_rows(fc):
    enc = fc.encrypt(rows(4))
    mixed = enc + [{**rows(1)[0], MARKER: None}]
    out = fc.encrypt(mixed)
    assert out[:4] == enc and out[4]["ssn"] != rows(1)[0]["ssn"] and out[4][MARKER].startswith("1:")
    assert fc.decrypt(out)[4]["ssn"] == rows(1)[0]["ssn"]


def test_data_without_marker_is_assumed_encrypted(fc):
    enc = fc.encrypt(rows())
    stripped = [{k: v for k, v in r.items() if k != MARKER} for r in enc]
    assert fc.decrypt(stripped)[0]["notes"] == "note 0"


# 2. legal holds -------------------------------------------------------------------------------
def test_legal_hold_blocks_shredding_until_released(fc):
    enc = fc.encrypt(rows())
    fc.hold(["C1"], reason="litigation #77")
    r = fc.shred(["C1", "C2"], reason="GDPR")
    assert r.held == 1 and r.shredded == 1
    dec = fc.decrypt(enc)
    assert all(d["ssn"] for d, o in zip(dec, rows(), strict=True) if o["customer_id"] == "C1")
    assert all(d["ssn"] is None for d, o in zip(dec, rows(), strict=True) if o["customer_id"] == "C2")
    fc.release(["C1"])
    assert fc.shred(["C1"]).shredded == 1
    events = [json.loads(line)["event"] for line in open(fc.audit_path)]
    assert "hold" in events and "release_hold" in events


# 3. erasure certificates ----------------------------------------------------------------------
def test_certificate_is_signed_and_tamper_evident(fc, tmp_path):
    enc = fc.encrypt(rows())
    r = fc.shred(["C0"], reason="GDPR #881")
    cert = fc.certificate("GDPR #881", ["C0"], r, {"lake": fc.verify_shred(enc, ["C0"])})
    assert cert["all_verifications_passed"] and cert["outcome"]["shredded"] == 1
    assert cert["subjects"] == [fc.keystore.token("C0")] and "C0" not in json.dumps(cert)
    assert cert["not_erased_columns"] == ["merchant"]
    assert fc.verify_certificate(cert)
    forged = {**cert, "outcome": {**cert["outcome"], "shredded": 5}}
    assert not fc.verify_certificate(forged)
    other = Fincrypt(BASE, Keystore.create(tmp_path / "o.db", tmp_path / "o.json"))
    assert not other.verify_certificate(cert)
    with_ids = fc.certificate("x", ["C0"], r, include_ids=True)
    assert with_ids["subjects"] == ["C0"] and fc.verify_certificate(with_ids)
    assert verify_audit_log(fc.audit_path)[0]


# 4. purpose-based erasure ---------------------------------------------------------------------
def test_shred_one_purpose_keeps_the_rest(fc):
    enc = fc.encrypt(rows())
    r = fc.shred(["C0"], purpose="marketing", reason="opt-out")
    assert r.keys_destroyed == 1
    dec = fc.decrypt(enc)
    mine = [d for d, o in zip(dec, rows(), strict=True) if o["customer_id"] == "C0"]
    assert all(d["email"] is None and d["ssn"] and d["notes"] for d in mine)
    assert fc.verify_shred(enc, ["C0"], purpose="marketing").ok
    assert not fc.verify_shred(enc, ["C0"]).ok  # the default-purpose data is still there
    new = fc.encrypt(rows(4))  # new marketing data for C0 is not stored
    assert new[0]["email"] is None and new[0]["ssn"] and fc.last_stats.unreadable_values == 1
    assert fc.shred(["C0"]).shredded == 1 and fc.verify_shred(enc, ["C0"]).ok
    with pytest.raises(PolicyError):
        fc.shred(["C1"], purpose="sales")


# 5. retention expiry --------------------------------------------------------------------------
def test_retention_keys_per_period_and_expiry(tmp_path):
    pol = {**BASE, "retention": {"date_column": "txn_date", "granularity": "year", "keep": 2}}
    fc = Fincrypt(pol, Keystore.create(tmp_path / "k.db", tmp_path / "m.json"))
    data = rows()
    enc = fc.encrypt(data)
    assert fc.keystore.stats()["keys"] == 4 * 3 * 2  # customers x years x purposes
    fc.hold(["C3"], reason="audit")
    r = fc.expire("2024")
    assert r.keys_destroyed == 3 * 2 * 2 and r.held_keys_kept == 2 * 2
    dec = fc.decrypt(enc)
    for d, o in zip(dec, data, strict=True):
        old = o["txn_date"] < "2024"
        assert (d["ssn"] is None) == (old and o["customer_id"] != "C3")
    late = fc.encrypt([{**data[0], "txn_date": "2022-06-01"}])  # late data for an expired year
    assert late[0]["ssn"] is None and fc.last_stats.unreadable_values == 3
    fc.release(["C3"])  # the postponed expiry applies now
    assert all(d["ssn"] is None for d, o in zip(fc.decrypt(enc), data, strict=True) if o["txn_date"] < "2024")


def test_retention_cutoff_and_validation():
    import datetime as dt

    from fincrypt.policy import Policy

    p = Policy.from_dict({**BASE, "retention": {"date_column": "d", "keep": 84}})
    assert p.retention.cutoff(dt.date(2026, 12, 25)) == "2020-01"
    assert p.retention.period("2026-03-04T10:00") == "2026-03" and p.retention.period(dt.date(2025, 1, 2)) == "2025-01"
    with pytest.raises(PolicyError):
        p.retention.period("03/04/2026")
    with pytest.raises(PolicyError):
        Policy.from_dict({**BASE, "retention": {"date_column": "ssn"}})


# 6. dry run -----------------------------------------------------------------------------------
def test_impact_changes_nothing(fc):
    enc = fc.encrypt(rows())
    fc.hold(["C2"], reason="x")
    before = fc.keystore.stats()
    rep = fc.impact({"lake": enc, "copy": enc[:6]}, ["C0", "C2", "NOBODY"])
    assert rep.rows_by_source == {"lake": 3, "copy": 2} and rep.keys_by_purpose == {"default": 1, "marketing": 1}
    assert rep.held == 1 and rep.unknown == 1 and rep.columns_not_erased == ["merchant"]
    assert fc.keystore.stats() == before
    assert fc.impact({}, ["C0"], purpose="marketing").keys_to_destroy == 1


# 7. large files in chunks ---------------------------------------------------------------------
@pytest.mark.parametrize("ext", ["csv", "parquet", "jsonl"])
def test_chunked_files_match_whole_file(tmp_path, monkeypatch, ext):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FINCRYPT_MASTER_KEY", raising=False)
    assert main(["init"]) == 0
    (tmp_path / "fincrypt-policy.yaml").write_text(json.dumps({**BASE, "audit": {"path": "a.jsonl"}}))
    data = [{**r, "amount": str(r["amount"])} for r in rows(53)]
    src = f"in.{ext}"
    if ext == "parquet":
        pq.write_table(pa.Table.from_pylist(data), src)
    elif ext == "jsonl":
        with open(src, "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in data)
    else:
        import csv

        with open(src, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)
    assert main(["encrypt", src, f"enc.{ext}", "--chunk-size", "7"]) == 0
    assert main(["decrypt", f"enc.{ext}", f"dec.{ext}", "--chunk-size", "5"]) == 0
    from fincrypt.io import read_table

    out = read_table(f"dec.{ext}")
    out = out.to_pylist() if ext == "parquet" else out
    assert [o["ssn"] for o in out] == [r["ssn"] for r in data] and len(out) == 53
    events = [json.loads(line) for line in open("a.jsonl")]
    assert [e["event"] for e in events] == ["decrypt"] and events[0]["rows"] == 53  # one audit entry per file


# 8. Kafka -------------------------------------------------------------------------------------
def test_kafka_serializers(fc):
    from fincrypt.kafka import DecryptingDeserializer, EncryptingSerializer, subject_key

    ser, de = EncryptingSerializer(fc), DecryptingDeserializer(fc, audit_every=3)
    topic = [ser(r) for r in rows(5)]
    assert all(b"c0@x.com" not in m for m in topic) and ser(None) is None
    assert de(topic[0])["email"] == "c0@x.com" and de(None) is None
    assert subject_key(fc, rows(1)[0]) == fc.keystore.token("C0").encode()
    fc.shred(["C1"])
    got = [de(m) for m in topic[1:]]
    assert got[0]["ssn"] is None and got[1]["ssn"] == rows(3)[2]["ssn"]
    de.flush()
    entries = [json.loads(line) for line in open(fc.audit_path) if '"decrypt"' in line]
    assert sum(e["rows"] for e in entries) == 5 and len(entries) == 2


# 9. test-data masking -------------------------------------------------------------------------
def test_mask(tmp_path):
    from fincrypt.mask import Masker

    pol = {"subject": "customer_id", "columns": {
        "ssn": "fpe", "card": {"mode": "fpe", "keep_first": 6, "keep_last": 4, "luhn": True},
        "email": "deterministic", "notes": "randomized", "acct": "deterministic"}}  # fmt: skip
    data = [
        {"customer_id": "C1", "ssn": "512-34-8876", "card": "4111111111111111", "email": "a@bank.com",
         "notes": "vip", "acct": 1234567, "amount": 5},
        {"customer_id": "C1", "ssn": "512-34-8876", "card": "4111111111111111", "email": "a@bank.com",
         "notes": "N/A", "acct": 1234567, "amount": 6},
    ]  # fmt: skip
    key = secrets.token_bytes(32)
    m = Masker(pol, key).mask(data)
    a = m[0]
    assert a["ssn"] != "512-34-8876" and len(a["ssn"]) == 11 and a["ssn"][3] == "-"
    assert luhn_valid(a["card"]) and a["card"][:6] == "411111" and a["card"][-4:] == "1111"
    assert a["email"].endswith("@example.com") and a["customer_id"].startswith("subj_")
    assert isinstance(a["acct"], int) and a["amount"] == 5
    assert m[0]["ssn"] == m[1]["ssn"] and m[0]["customer_id"] == m[1]["customer_id"]  # joins survive
    assert Masker(pol, key).mask(data) == m and Masker(pol).mask(data) != m
    with pytest.raises(ValueError):
        Masker(pol).mask([{**data[0], MARKER: "1:ssn"}])


# 10. AWS KMS ----------------------------------------------------------------------------------
class FakeKms:
    """Stands in for boto3's KMS client: encrypts data keys under a local key, checks the context."""

    def __init__(self):
        self.key, self.calls = AESGCM(secrets.token_bytes(32)), []

    def generate_data_key(self, KeyId, KeySpec, EncryptionContext):  # noqa: N803
        self.calls.append("generate")
        pt = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        ctx = json.dumps([KeyId, EncryptionContext], sort_keys=True).encode()
        return {"Plaintext": pt, "CiphertextBlob": nonce + self.key.encrypt(nonce, pt, ctx)}

    def decrypt(self, CiphertextBlob, KeyId, EncryptionContext):  # noqa: N803
        self.calls.append("decrypt")
        ctx = json.dumps([KeyId, EncryptionContext], sort_keys=True).encode()
        return {"Plaintext": self.key.decrypt(CiphertextBlob[:12], CiphertextBlob[12:], ctx)}


def test_kms_master_keys(tmp_path, monkeypatch):
    from fincrypt import kms

    fake = FakeKms()
    monkeypatch.setattr(kms, "default_client", lambda: fake)
    arn = "arn:aws:kms:us-east-1:111122223333:key/demo"
    mk = kms.KmsMasterKeys.create(arn)
    mk.save(tmp_path / "m.json")
    saved = json.loads((tmp_path / "m.json").read_text())
    assert saved["provider"] == "aws-kms" and base64.b64encode(mk.keys[1]).decode() not in json.dumps(saved)
    fc = Fincrypt(BASE, Keystore.create(tmp_path / "k.db", mk))
    enc = fc.encrypt(rows())
    fc.keystore.close()
    again = Fincrypt(BASE, Keystore.open(tmp_path / "k.db", tmp_path / "m.json"))  # loads through KMS
    assert again.decrypt(enc)[0]["ssn"] == rows()[0]["ssn"]
    res = again.rotate_master()
    assert res.new_version == 2 and fake.calls.count("generate") == 2
    again.keystore.master.retire(1)
    again.keystore.master.save(tmp_path / "m.json")
    assert list(json.loads((tmp_path / "m.json").read_text())["keys"]) == ["2"]
    saved = json.loads((tmp_path / "m.json").read_text())
    saved["kms_key_id"] = "arn:aws:kms:us-east-1:111122223333:key/other"
    with pytest.raises(Exception):  # noqa: B017  the fake raises InvalidTag, boto3 an InvalidCiphertextException
        kms.KmsMasterKeys.from_dict(saved)


# 11. data residency ---------------------------------------------------------------------------
def test_residency_keeps_keys_in_region(tmp_path):
    pol = {**BASE, "residency": {"column": "country", "regions": {"EU": ["DE", "FR"], "US": ["US"]}, "default": "US"}}
    eu = Keystore.create(tmp_path / "eu.db", tmp_path / "eu.json")
    us = Keystore.create(tmp_path / "us.db", tmp_path / "us.json")
    fc = Fincrypt(pol, {"EU": eu, "US": us})
    data = [{**r, "country": ["DE", "US", "FR", None][i % 4]} for i, r in enumerate(rows())]
    enc = fc.encrypt(data)
    assert eu.stats()["subjects"] == 2 and us.stats()["subjects"] == 2
    assert fc.decrypt(enc)[0]["ssn"] == data[0]["ssn"]
    assert fc.shred(["C0"]).shredded == 1 and eu.is_shredded("C0") and us.is_shredded("C0")
    assert fc.decrypt(enc)[0]["ssn"] is None
    with pytest.raises(PolicyError):
        Fincrypt(pol, eu)
    with pytest.raises(PolicyError):
        Fincrypt({**pol, "residency": {"column": "country", "regions": {"EU": ["DE"]}}}, {"EU": eu}).encrypt(
            [{**data[1], "country": "JP"}]
        )


def test_residency_from_policy_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Keystore.create("eu.db", "eu.json").close()
    Keystore.create("us.db", "us.json").close()
    pol = {**BASE, "residency": {"column": "country", "default": "US", "regions": {"EU": ["DE"]},
           "keystores": {"EU": {"keystore": "eu.db", "master": "eu.json"},
                         "US": {"keystore": "us.db", "master": "us.json"}}}}  # fmt: skip
    (tmp_path / "fincrypt-policy.yaml").write_text(json.dumps(pol))
    import csv

    data = [{**r, "country": "DE" if i % 2 else "US", "amount": str(r["amount"])} for i, r in enumerate(rows())]
    with open("in.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(data[0]))
        w.writeheader()
        w.writerows(data)
    assert main(["encrypt", "in.csv", "enc.csv"]) == 0
    assert main(["shred", "C1", "-y", "--verify", "enc.csv", "--certificate", "cert.json"]) == 0
    assert main(["verify-certificate", "cert.json"]) == 0
    assert main(["rotate-master"]) == 0
    assert main(["decrypt", "enc.csv", "dec.csv"]) == 0
    fc = Fincrypt.open("fincrypt-policy.yaml")
    assert fc.keystores["EU"].stats()["active_master_version"] == 2
    assert os.path.exists("cert.json")


def test_cli_compliance_commands(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FINCRYPT_MASTER_KEY", raising=False)
    assert main(["init"]) == 0
    pol = {
        **BASE,
        "retention": {"date_column": "txn_date", "granularity": "year", "keep": 2},
        "audit": {"path": "fincrypt-audit.jsonl"},
    }
    (tmp_path / "fincrypt-policy.yaml").write_text(json.dumps(pol))
    import csv

    data = [{**r, "amount": str(r["amount"])} for r in rows()]
    with open("in.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(data[0]))
        w.writeheader()
        w.writerows(data)
    assert main(["encrypt", "in.csv", "enc.csv"]) == 0
    assert main(["encrypt", "enc.csv", "enc2.csv"]) == 0  # rerun: nothing re-encrypted
    assert open("enc.csv").read() == open("enc2.csv").read()
    assert main(["hold", "C1"]) == 2  # a reason is required
    assert main(["hold", "C1", "--reason", "case 77"]) == 0
    assert main(["holds"]) == 0
    assert main(["impact", "C0", "C1", "--scan", "enc.csv"]) == 0
    assert main(["impact", "C0", "--scan", "enc.csv", "--json"]) == 0
    assert (
        main(["shred", "C0", "C1", "-y", "--verify", "enc.csv", "--certificate", "c.json", "--request-id", "R1"]) == 0
    )
    assert main(["shred", "C2", "-y", "--purpose", "marketing"]) == 0
    assert main(["verify-shred", "enc.csv", "C2", "--purpose", "marketing"]) == 0
    assert main(["expire", "--before", "2024", "-y"]) == 0
    assert main(["release", "C1"]) == 0
    assert main(["verify-certificate", "c.json"]) == 0
    cert = json.loads(open("c.json").read())
    cert["request_id"] = "forged"
    open("c.json", "w").write(json.dumps(cert))
    assert main(["verify-certificate", "c.json"]) == 1
    assert main(["mask", "in.csv", "masked.csv"]) == 0
    assert main(["status"]) == 0
    assert main(["verify-audit"]) == 0
    out = capsys.readouterr().out
    for text in (
        "48 value(s) were already encrypted",
        "placed 1 subject(s) under legal hold",
        "make 3 row(s) unreadable in enc.csv",
        "skip 1 subject(s) under legal hold",
        "on legal hold (not erased) 1",
        "verify enc.csv: PASS",
        "erasure certificate -> c.json",
        "INVALID",
        "masked 12 rows",
        "chain intact",
    ):
        assert text in out, text
    masked = open("masked.csv").read()
    assert "512-34-8870" not in masked and "c0@x.com" not in masked
