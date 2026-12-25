import shutil

import pytest
from cryptography.exceptions import InvalidTag

from fincrypt import FincryptError, KeyNotFound, Keystore, MasterKeys


def test_create_open_and_tokens(tmp_path, ks):
    t = ks.token("C1")
    assert t == ks.token("C1") and t != ks.token("C2") and t.startswith("sub_")
    ks.keys_for_tokens([t], create=True)
    ks.close()
    again = Keystore.open(tmp_path / "keys.db", tmp_path / "master.json")
    assert again.token("C1") == t and again.has_subject("C1")
    with pytest.raises(FincryptError):
        Keystore.create(tmp_path / "keys.db")


def test_wrong_master_key_fails(tmp_path, ks):
    ks.keys_for_tokens([ks.token("C1")], create=True)
    ks.close()
    with pytest.raises(InvalidTag):
        Keystore.open(tmp_path / "keys.db", MasterKeys.generate())


def test_unknown_subject_raises(ks):
    with pytest.raises(KeyNotFound):
        ks.keys_for_tokens([ks.token("nobody")], create=False)


def test_shred_removes_key_bytes_from_file(tmp_path, ks):
    t = ks.token("C1")
    ks.keys_for_tokens([t, ks.token("C2")], create=True)
    wrapped = ks.db.execute("SELECT wrapped FROM subject_keys WHERE token = ?", (t,)).fetchone()[0]
    assert wrapped in (tmp_path / "keys.db").read_bytes()
    r = ks.shred(["C1"], reason="test")
    assert r.shredded == 1
    assert wrapped not in (tmp_path / "keys.db").read_bytes()  # gone from the file, not just unlinked
    assert ks.is_shredded("C1") and not ks.has_subject("C1")
    assert ks.keys_for_tokens([t], create=False)[t] is None
    assert ks.keys_for_tokens([t], create=True)[t] is None  # never re-created
    assert ks.shred(["C1"]).already_shredded == 1


def test_shred_unknown_subject_blocks_future_keys(ks):
    r = ks.shred(["future"])
    assert r.unknown == 1
    t = ks.token("future")
    assert ks.keys_for_tokens([t], create=True)[t] is None


def test_backup_restore_then_reapply_tombstones(tmp_path, ks):
    ks.keys_for_tokens([ks.token("C1"), ks.token("C2")], create=True)
    shutil.copy(tmp_path / "keys.db", tmp_path / "backup.db")
    ks.shred(["C1"])
    ks.export_tombstones(tmp_path / "shred-log.jsonl")
    restored = Keystore.open(tmp_path / "backup.db", tmp_path / "master.json")
    assert restored.has_subject("C1")  # the old backup still had the key
    restored.apply_tombstones(tmp_path / "shred-log.jsonl")
    assert restored.is_shredded("C1") and not restored.has_subject("C1") and restored.has_subject("C2")


def test_rotate_master_rewraps_without_changing_keys(tmp_path, ks):
    toks = [ks.token(f"C{i}") for i in range(50)]
    before = ks.keys_for_tokens(toks, create=True)
    res = ks.rotate_master()
    assert res.rewrapped == 50 + ks.stats()["scoped_keys"] and res.new_version == 2 and res.old_versions == [1]
    ks.master.retire(1)
    ks.master.save(tmp_path / "master.json")
    ks.close()
    again = Keystore.open(tmp_path / "keys.db", tmp_path / "master.json")
    after = again.keys_for_tokens(toks, create=False)
    assert all(before[t].gcm == after[t].gcm for t in toks)
    assert again.stats()["master_versions_in_use"] == [2]


def test_master_key_from_env(monkeypatch, tmp_path):
    import base64
    import os

    monkeypatch.setenv("FINCRYPT_MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
    k = Keystore(tmp_path / "env.db", MasterKeys.from_env())
    k.keys_for_tokens([k.token("x")], create=True)
    assert k.stats()["subjects"] == 1
