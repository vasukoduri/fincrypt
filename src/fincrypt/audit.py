"""Tamper-evident audit log of decrypts, shreds and key rotations.

Each line is a JSON object holding the SHA-256 of the previous line, so editing or deleting a line
breaks the chain and :func:`verify` reports where. Subject ids are never written, only counts and
pseudonymous tokens.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import time
from pathlib import Path

GENESIS = "0" * 64


def _actor() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def _last_hash(path: Path) -> str:
    if not path.exists() or path.stat().st_size == 0:
        return GENESIS
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        block = min(size, 65536)
        f.seek(size - block)
        lines = f.read().splitlines()
    for line in reversed(lines):
        if line.strip():
            return json.loads(line)["hash"]
    return GENESIS


def record(path: str | os.PathLike | None, event: str, **fields) -> dict | None:
    """Append one event. Does nothing when ``path`` is None."""
    if not path:
        return None
    p = Path(path)
    entry = {"ts": round(time.time(), 3), "event": event, "actor": fields.pop("actor", None) or _actor()}
    entry.update({k: v for k, v in fields.items() if v is not None})
    entry["prev"] = _last_hash(p)
    body = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    entry["hash"] = hashlib.sha256(body.encode()).hexdigest()
    with open(p, "a") as f:
        f.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
    return entry


def read(path: str | os.PathLike) -> list[dict]:
    return [json.loads(line) for line in open(path) if line.strip()]


def verify(path: str | os.PathLike) -> tuple[bool, str]:
    """Check the hash chain. Returns (ok, message)."""
    prev = GENESIS
    n = 0
    for n, line in enumerate(open(path), 1):
        if not line.strip():
            continue
        entry = json.loads(line)
        h = entry.pop("hash", None)
        if entry.get("prev") != prev:
            return False, f"line {n}: chain broken (a line before it was changed, removed or reordered)"
        body = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        if hashlib.sha256(body.encode()).hexdigest() != h:
            return False, f"line {n}: contents were modified"
        prev = h
    return True, f"{n} entries, chain intact"
