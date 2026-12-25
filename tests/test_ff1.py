import random

import pytest

from fincrypt import FF1

K128 = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
K256 = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94")


@pytest.mark.parametrize(
    "key,radix,tweak,pt,ct",
    [  # NIST SP 800-38G sample vectors
        (K128, 10, "", "0123456789", "2433477484"),
        (K128, 10, "39383736353433323130", "0123456789", "6124200773"),
        (K128, 36, "3737373770717273373737", "0123456789abcdefghi", "a9tv40mll9kdu509eum"),
        (K256, 10, "", "0123456789", "6657667009"),
    ],
)
def test_nist_vectors(key, radix, tweak, pt, ct):
    f = FF1(key, radix)
    assert f.encrypt(pt, bytes.fromhex(tweak)) == ct
    assert f.decrypt(ct, bytes.fromhex(tweak)) == pt


def test_roundtrip_many_lengths_and_tweaks():
    rnd = random.Random(1)
    f = FF1(K256)
    for _ in range(500):
        x = "".join(rnd.choice("0123456789") for _ in range(rnd.randint(2, 30)))
        t = rnd.randbytes(rnd.randint(0, 40))
        y = f.encrypt(x, t)
        assert len(y) == len(x) and y.isdigit() and f.decrypt(y, t) == x


def test_tweak_changes_output():
    f = FF1(K128)
    assert f.encrypt("4111111111", b"a") != f.encrypt("4111111111", b"b")


def test_rejects_bad_input():
    f = FF1(K128)
    with pytest.raises(ValueError):
        f.encrypt("1")
    with pytest.raises(ValueError):
        f.encrypt("12a4")
    with pytest.raises(ValueError):
        FF1(b"short")
