import datetime as dt
from decimal import Decimal

import pytest

from fincrypt import FieldCipher, IntegrityError, luhn_valid
from fincrypt.cipher import FormatError


@pytest.fixture
def keys(ks):
    t1, t2 = ks.token("A"), ks.token("B")
    k = ks.keys_for_tokens([t1, t2], create=True)
    return k[t1], k[t2]


@pytest.mark.parametrize("mode", ["randomized", "deterministic"])
@pytest.mark.parametrize(
    "value",
    [
        "text",
        "",
        42,
        -7,
        3.25,
        True,
        False,
        Decimal("10.50"),
        dt.date(2025, 1, 2),
        dt.datetime(2025, 1, 2, 3, 4, 5),
        b"\x00\x01",
    ],
)
def test_types_roundtrip(keys, mode, value):
    f = FieldCipher("c", mode)
    out = f.decrypt(keys[0], f.encrypt(keys[0], value))
    assert out == value and type(out) is type(value)


def test_randomized_vs_deterministic(keys):
    a, b = keys
    r, d = FieldCipher("c", "randomized"), FieldCipher("c", "deterministic")
    assert r.encrypt(a, "x") != r.encrypt(a, "x")
    assert d.encrypt(a, "x") == d.encrypt(a, "x")
    assert d.encrypt(a, "x") != d.encrypt(b, "x")  # per-subject keys


def test_column_and_subject_binding(keys):
    a, b = keys
    c = FieldCipher("email", "deterministic").encrypt(a, "a@x.com")
    with pytest.raises(IntegrityError):
        FieldCipher("name", "deterministic").decrypt(a, c)
    with pytest.raises(IntegrityError):
        FieldCipher("email", "deterministic").decrypt(b, c)
    tampered = c[:-2] + ("A" if c[-2] != "A" else "B") + c[-1]
    with pytest.raises(IntegrityError):
        FieldCipher("email", "deterministic").decrypt(a, tampered)


def test_hmac_is_one_way_and_stable(keys):
    f = FieldCipher("p", "hmac")
    t = f.encrypt(keys[0], "302-555-0100")
    assert t.startswith("fc1h:") and t == f.encrypt(keys[0], "302-555-0100")
    assert f.decrypt(keys[0], t) == t


def test_fpe_preserves_format(keys):
    f = FieldCipher("ssn", "fpe")
    e = f.encrypt(keys[0], "512-34-8876")
    assert len(e) == 11 and e[3] == "-" and e[6] == "-" and e != "512-34-8876"
    assert f.decrypt(keys[0], e) == "512-34-8876"


def test_fpe_card_keeps_bin_last4_and_luhn(keys):
    f = FieldCipher("card", "fpe", keep_first=6, keep_last=4, luhn=True)
    for card in ["4111111111111111", "5500005555555559", "4111 1111 1111 1111", "6011111111111117"]:
        e = f.encrypt(keys[0], card)
        digits = "".join(ch for ch in e if ch.isdigit())
        src = "".join(ch for ch in card if ch.isdigit())
        assert luhn_valid(digits) and digits[:6] == src[:6] and digits[-4:] == src[-4:] and len(e) == len(card)
        assert f.decrypt(keys[0], e) == card


def test_fpe_short_domain_falls_back_to_randomized(keys):
    # a 15-digit Amex keeping 6 + 4 digits leaves 5 to encrypt, below the NIST minimum of 6
    f = FieldCipher("card", "fpe", keep_first=6, keep_last=4, luhn=True)
    e = f.encrypt(keys[0], "378282246310005")
    assert e.startswith("fc1r:") and f.decrypt(keys[0], e) == "378282246310005"


def test_fpe_malformed_values(keys):
    f = FieldCipher("ssn", "fpe")
    e = f.encrypt(keys[0], "N/A")
    assert e.startswith("fc1r:") and f.decrypt(keys[0], e) == "N/A"
    with pytest.raises(FormatError):
        f.encrypt(keys[0], "12345", on_invalid="error")  # below the NIST minimum domain
    with pytest.raises(FormatError):
        FieldCipher("card", "fpe", luhn=True).encrypt(keys[0], "4111111111111112", on_invalid="error")


def test_none_passthrough(keys):
    for m in ["randomized", "deterministic", "fpe", "hmac"]:
        assert FieldCipher("c", m).encrypt(keys[0], None) is None
