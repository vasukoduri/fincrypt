import csv
import json
import os

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from fincrypt.cli import main
from fincrypt.policy import EXAMPLE

ROWS = [
    {
        "customer_id": f"C{i % 5}",
        "ssn": f"5{i % 10}2-34-88{i % 10}6",
        "card_number": "4111111111111111",
        "email": f"u{i % 5}@x.com",
        "phone": "302-555-0100",
        "notes": "hi",
        "merchant_id": "M1",
        "amount": str(i),
    }
    for i in range(30)
]


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FINCRYPT_MASTER_KEY", raising=False)
    assert main(["init"]) == 0
    with open("data.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(ROWS[0]))
        w.writeheader()
        w.writerows(ROWS)
    pq.write_table(pa.Table.from_pylist(ROWS), "data.parquet")
    return tmp_path


def test_init_creates_files(work):
    assert {"fincrypt-keys.db", "fincrypt-master.json", "fincrypt-policy.yaml"} <= set(os.listdir(work))
    assert (work / "fincrypt-policy.yaml").read_text() == EXAMPLE
    assert oct((work / "fincrypt-master.json").stat().st_mode)[-3:] == "600"
    assert oct((work / "fincrypt-keys.db").stat().st_mode)[-3:] == "600"


@pytest.mark.parametrize("ext", ["csv", "parquet", "jsonl"])
def test_encrypt_decrypt_shred_verify(work, ext, capsys):
    src = "data.parquet" if ext == "parquet" else "data.csv"
    assert main(["encrypt", src, f"enc.{ext}"]) == 0
    assert main(["decrypt", f"enc.{ext}", f"dec.{ext}", "--role", "admin", "--purpose", "test"]) == 0
    if ext == "parquet":
        dec = pq.read_table("dec.parquet").to_pylist()
    elif ext == "jsonl":
        dec = [json.loads(line) for line in open("dec.jsonl")]
    else:
        dec = list(csv.DictReader(open("dec.csv")))
    assert [d["ssn"] for d in dec] == [r["ssn"] for r in ROWS]
    assert main(["verify-shred", f"enc.{ext}", "C1"]) == 1  # not shredded yet
    assert main(["shred", "C1", "--reason", "test", "-y"]) == 0
    assert main(["verify-shred", f"enc.{ext}", "C1"]) == 0
    out = capsys.readouterr().out
    assert "PASS: 6 row(s)" in out and "still readable:            merchant_id" in out


def test_rotate_status_tombstones_audit(work, capsys):
    assert main(["encrypt", "data.csv", "enc.csv"]) == 0
    assert main(["shred", "C2", "-y"]) == 0
    assert main(["rotate-master", "--retire-old"]) == 0
    assert main(["decrypt", "enc.csv", "dec.csv", "--role", "admin"]) == 0  # still decrypts after rotation
    assert main(["status"]) == 0
    assert main(["tombstones", "export", "log.jsonl"]) == 0
    assert main(["tombstones", "apply", "log.jsonl"]) == 0
    assert main(["verify-audit"]) == 0
    out = capsys.readouterr().out
    assert '"master_versions_in_use": [\n    2\n  ]' in out and "chain intact" in out


def test_errors_are_clean(work, capsys):
    assert main(["decrypt", "missing.csv", "o.csv", "--role", "admin"]) == 2
    assert main(["decrypt", "data.csv", "o.csv", "--role", "nobody"]) == 2
    assert "unknown role" in capsys.readouterr().err


def test_demo(tmp_path, capsys):
    assert main(["demo", "--rows", "400", "--dir", str(tmp_path / "d")]) == 0
    out = capsys.readouterr().out
    assert "verify PASS" in out and "chain intact" in out and "0 rows changed" in out
    assert "signature valid: True" in out


def test_parquet_without_pyarrow_is_a_clean_error(work, monkeypatch, capsys):
    import builtins

    real = builtins.__import__

    def fake(name, *a, **k):
        if name.startswith("pyarrow"):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    assert main(["encrypt", "data.csv", "out.parquet"]) == 2
    assert 'pip install "fincrypt[parquet]"' in capsys.readouterr().err
    assert not (work / "out.parquet").exists()
