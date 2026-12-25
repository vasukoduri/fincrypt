"""AWS KMS master keys.

The master key file holds only KMS-encrypted master keys (``CiphertextBlob``), never a usable key. At
start-up fincrypt asks KMS to decrypt each version once (one API call per version), then wraps and
unwraps customer keys locally, so there's no KMS call per customer and no throttling. Revoking the
process's KMS permission locks the keystore; scheduling the KMS key for deletion destroys every
customer key at once.

Needs ``pip install "fincrypt[aws]"`` (boto3) and AWS credentials with ``kms:GenerateDataKey`` and
``kms:Decrypt`` on the key.
"""

from __future__ import annotations

import base64

from .errors import FincryptError
from .keystore import MasterKeys


def default_client():
    try:
        import boto3
    except ImportError:
        raise FincryptError('AWS KMS needs boto3: pip install "fincrypt[aws]"') from None
    return boto3.client("kms")


def _context(version: int) -> dict:
    return {"fincrypt": "master-key", "version": str(version)}


class KmsMasterKeys(MasterKeys):
    """Master keys protected by an AWS KMS key (by ARN, key id or alias)."""

    def __init__(self, kms_key_id: str, keys: dict[int, bytes], blobs: dict[int, bytes], active: int, client=None):
        super().__init__(keys, active)
        self.kms_key_id = kms_key_id
        self.blobs = dict(blobs)
        self._client = client

    @property
    def client(self):
        if self._client is None:
            self._client = default_client()
        return self._client

    @classmethod
    def create(cls, kms_key_id: str, client=None) -> KmsMasterKeys:
        client = client or default_client()
        r = client.generate_data_key(KeyId=kms_key_id, KeySpec="AES_256", EncryptionContext=_context(1))
        return cls(kms_key_id, {1: r["Plaintext"]}, {1: r["CiphertextBlob"]}, 1, client)

    @classmethod
    def from_dict(cls, data: dict, client=None) -> KmsMasterKeys:
        client = client or default_client()
        kid = data["kms_key_id"]
        keys, blobs = {}, {}
        for v, b64 in data["keys"].items():
            blob = base64.b64decode(b64)
            r = client.decrypt(CiphertextBlob=blob, KeyId=kid, EncryptionContext=_context(int(v)))
            keys[int(v)] = r["Plaintext"]
            blobs[int(v)] = blob
        return cls(kid, keys, blobs, int(data["active"]), client)

    def to_dict(self) -> dict:
        return {
            "provider": "aws-kms",
            "kms_key_id": self.kms_key_id,
            "active": self.active,
            "keys": {str(v): base64.b64encode(b).decode() for v, b in self.blobs.items()},
        }

    def add_version(self) -> int:
        v = max(self.keys) + 1
        r = self.client.generate_data_key(KeyId=self.kms_key_id, KeySpec="AES_256", EncryptionContext=_context(v))
        self.keys[v] = r["Plaintext"]
        self.blobs[v] = r["CiphertextBlob"]
        self.active = v
        return v

    def retire(self, version: int) -> None:
        super().retire(version)
        self.blobs.pop(version, None)
