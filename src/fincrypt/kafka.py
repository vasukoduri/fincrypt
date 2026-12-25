"""Encrypting serializers for Kafka (and any message stream).

Messages in compacted or long-retention topics can't be edited, but they can be shredded: encrypt each
message's sensitive fields with the customer's key, and destroying the key erases them from the topic,
its replicas and every consumer's copy.

The classes are plain callables, so they work with confluent-kafka and kafka-python without fincrypt
depending on either::

    # confluent-kafka
    producer = SerializingProducer({"bootstrap.servers": "...",
                                    "key.serializer": lambda r, ctx: subject_key(fc, r),
                                    "value.serializer": EncryptingSerializer(fc)})
    # kafka-python
    producer = KafkaProducer(value_serializer=EncryptingSerializer(fc))
    consumer = KafkaConsumer("payments", value_deserializer=DecryptingDeserializer(fc, role="fraud_analyst"))
"""

from __future__ import annotations

import json

from .frame import Fincrypt, Stats


class EncryptingSerializer:
    """dict -> JSON bytes with the policy's fields encrypted. ``None`` passes through (Kafka tombstones)."""

    def __init__(self, fc: Fincrypt, encoding: str = "utf-8"):
        self.fc = fc
        self.encoding = encoding

    def __call__(self, value, ctx=None) -> bytes | None:
        if value is None:
            return None
        return json.dumps(self.fc.encrypt_record(value), default=str, separators=(",", ":")).encode(self.encoding)


class DecryptingDeserializer:
    """JSON bytes -> dict, decrypted for ``role``. Fields of shredded customers come back as None.

    Decrypts are audited in batches: one audit entry per ``audit_every`` messages, and on :meth:`flush`.
    """

    def __init__(
        self,
        fc: Fincrypt,
        role: str | None = None,
        actor: str | None = None,
        purpose: str | None = None,
        source: str | None = None,
        audit_every: int = 10_000,
        encoding: str = "utf-8",
    ):
        self.fc, self.role, self.actor, self.purpose, self.source = fc, role, actor, purpose, source
        self.audit_every = audit_every
        self.encoding = encoding
        self._pending = Stats()

    def __call__(self, data: bytes | None, ctx=None) -> dict | None:
        if data is None:
            return None
        out = self.fc.decrypt_record(json.loads(data.decode(self.encoding)), role=self.role)
        self._pending.add(self.fc.last_stats)
        if self._pending.rows >= self.audit_every:
            self.flush()
        return out

    def flush(self) -> None:
        """Write the audit entry for messages decrypted since the last flush."""
        if self._pending.rows:
            self.fc.record_decrypt(self._pending, self.role, self.actor, self.purpose, self.source or "kafka")
            self._pending = Stats()


def subject_key(fc: Fincrypt, record: dict, ctx=None) -> bytes:
    """Message key: the customer's pseudonymous token, so one customer's messages share a partition and
    compaction works, without putting the customer id in the key."""
    v = record[fc.policy.subject_column]
    ks = fc.keystores[fc._region({k: [x] for k, x in record.items()}, 0)]
    return (v if str(v).startswith("sub_") else ks.token(v)).encode()
