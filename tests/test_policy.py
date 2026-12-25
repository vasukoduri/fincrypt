import pytest

from fincrypt import Policy, PolicyError
from fincrypt.policy import EXAMPLE


def test_example_policy_loads(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(EXAMPLE)
    pol = Policy.from_yaml(p)
    assert pol.subject_column == "customer_id" and pol.columns["card_number"].luhn
    assert pol.global_columns() == ["merchant_id"] and "fraud_analyst" in pol.roles
    assert len(pol.fingerprint()) == 16


@pytest.mark.parametrize(
    "bad",
    [
        {"columns": {"a": "fpe"}},
        {"subject": "id", "columns": {}},
        {"subject": "id", "columns": {"a": "rot13"}},
        {"subject": "id", "columns": {"a": {"mode": "fpe", "keepfirst": 6}}},
        {"subject": "id", "columns": {"a": {"mode": "randomized", "luhn": True}}},
        {"subject": "id", "columns": {"id": "randomized"}},
        {"subject": "id", "columns": {"a": "hmac"}, "roles": {"r": {"default": "peek"}}},
        {"subject": "id", "columns": {"a": "hmac"}, "on_shredded": "ignore"},
        {"subject": {"column": "id", "mode": "hash"}, "columns": {"a": "hmac"}},
        {"subject": "id", "columns": {"a": {"mode": "fpe", "scope": "team"}}},
    ],
)
def test_invalid_policies(bad):
    with pytest.raises(PolicyError):
        Policy.from_dict(bad)
