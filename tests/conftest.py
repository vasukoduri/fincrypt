import pytest

from fincrypt import Fincrypt, Keystore

POLICY = {
    "subject": {"column": "customer_id", "mode": "tokenize"},
    "columns": {
        "ssn": {"mode": "fpe"},
        "card": {"mode": "fpe", "keep_first": 6, "keep_last": 4, "luhn": True},
        "email": {"mode": "deterministic"},
        "phone": {"mode": "hmac"},
        "notes": {"mode": "randomized"},
        "merchant": {"mode": "deterministic", "scope": "global"},
    },
    "roles": {
        "admin": {"default": "full"},
        "analyst": {"default": "hide", "columns": {"card": "last4", "email": "full", "merchant": "full"}},
        "ds": {"default": "ciphertext"},
    },
}

ROWS = [
    {
        "customer_id": "C1",
        "ssn": "512-34-8876",
        "card": "4111111111111111",
        "email": "a@x.com",
        "phone": "302-555-0100",
        "notes": "vip",
        "merchant": "M1",
        "amount": 10.5,
    },
    {
        "customer_id": "C2",
        "ssn": "523-45-6780",
        "card": "5500005555555559",
        "email": "b@x.com",
        "phone": "302-555-0101",
        "notes": "late payer",
        "merchant": "M1",
        "amount": 20.0,
    },
    {
        "customer_id": "C1",
        "ssn": "512-34-8876",
        "card": "4111111111111111",
        "email": "a@x.com",
        "phone": "302-555-0100",
        "notes": None,
        "merchant": "M2",
        "amount": 30.0,
    },
    {
        "customer_id": "C3",
        "ssn": "N/A",
        "card": None,
        "email": "c@x.com",
        "phone": "302-555-0102",
        "notes": "new",
        "merchant": "M1",
        "amount": 40.0,
    },
]


@pytest.fixture
def ks(tmp_path):
    k = Keystore.create(tmp_path / "keys.db", tmp_path / "master.json")
    yield k
    k.close()


@pytest.fixture
def fc(ks, tmp_path):
    return Fincrypt(POLICY, ks, audit_path=str(tmp_path / "audit.jsonl"))


@pytest.fixture
def policy():
    return {**POLICY}


@pytest.fixture
def rows():
    return [dict(r) for r in ROWS]
