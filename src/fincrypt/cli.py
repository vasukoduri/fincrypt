"""Command-line interface: ``fincrypt init | encrypt | decrypt | shred | impact | hold | expire | mask | ...``"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, audit
from .errors import FincryptError
from .frame import Fincrypt, ShredReport, Stats
from .io import DEFAULT_CHUNK, ChunkWriter, check_output, iter_chunks, read_table, write_table
from .keystore import Keystore
from .policy import EXAMPLE

DEFAULT_KEYSTORE = "fincrypt-keys.db"
DEFAULT_MASTER = "fincrypt-master.json"
DEFAULT_POLICY = "fincrypt-policy.yaml"


def _opt(args, name: str, env: str, default: str) -> str:
    return getattr(args, name, None) or os.environ.get(env) or default


def _policy_path(args) -> str:
    return _opt(args, "policy", "FINCRYPT_POLICY", DEFAULT_POLICY)


def _master_arg(args):
    master = getattr(args, "master", None) or os.environ.get("FINCRYPT_MASTER_FILE")
    if master is None and not os.environ.get("FINCRYPT_MASTER_KEY"):
        master = DEFAULT_MASTER
    return master


def _fc(args) -> Fincrypt:
    ks_path = _opt(args, "keystore", "FINCRYPT_KEYSTORE", DEFAULT_KEYSTORE)
    return Fincrypt.open(_policy_path(args), ks_path, _master_arg(args), getattr(args, "audit", None))


def _subjects(args, required: bool = True) -> list[str]:
    subs = list(getattr(args, "subjects", None) or [])
    if getattr(args, "file", None):
        subs += [line.strip() for line in open(args.file) if line.strip()]
    if required and not subs:
        raise FincryptError("give subject ids, or --file with one id per line")
    return subs


def _save_masters(fc: Fincrypt, args) -> None:
    pol = fc.policy
    if pol.residency and pol.residency.keystores:
        base = Path(_policy_path(args)).resolve().parent
        for region, spec in pol.residency.keystores.items():
            if spec.get("master"):
                fc.keystores[region].master.save(base / spec["master"])
    else:
        m = _master_arg(args)
        if m:
            fc.keystore.master.save(m)


def _chunks(path, size: int):
    if size and size > 0:
        yield from iter_chunks(path, size)
    else:
        yield read_table(path)


# -- commands --------------------------------------------------------------------------------
def cmd_init(args) -> int:
    ks_path = _opt(args, "keystore", "FINCRYPT_KEYSTORE", DEFAULT_KEYSTORE)
    master_path = args.master or DEFAULT_MASTER
    if args.kms_key_id:
        from .kms import KmsMasterKeys

        mk = KmsMasterKeys.create(args.kms_key_id)
        mk.save(master_path)
        Keystore.create(ks_path, mk).close()
        print(f"created keystore      {ks_path}")
        print(f"master key            {master_path}   (encrypted by AWS KMS key {args.kms_key_id}; safe to store)")
    else:
        Keystore.create(ks_path, master_path).close()
        print(f"created keystore      {ks_path}")
        print(f"master key            {master_path}   (keep it out of git and away from the data; chmod 600)")
    pol = args.policy or DEFAULT_POLICY
    if not Path(pol).exists():
        Path(pol).write_text(EXAMPLE)
        print(f"example policy        {pol}   (edit the column names to match your data)")
    return 0


def cmd_encrypt(args) -> int:
    check_output(args.output)
    fc = _fc(args)
    t = time.time()
    total = Stats()
    with ChunkWriter(args.output) as w:
        for chunk in _chunks(args.input, args.chunk_size):
            w.write(fc.encrypt(chunk))
            total.add(fc.last_stats)
    print(
        f"encrypted {total.rows:,} rows ({total.new_keys:,} new keys), columns: {', '.join(total.columns)} "
        f"in {time.time() - t:.1f}s -> {args.output}"
    )
    if total.already_encrypted_values:
        print(f"  {total.already_encrypted_values:,} value(s) were already encrypted and left as they were")
    if total.randomized_fallbacks:
        print(
            f"  {total.randomized_fallbacks:,} malformed value(s) in format-preserving columns were randomized instead"
        )
    if total.shredded_rows:
        print(
            f"  {total.shredded_rows:,} row(s) of shredded subjects {'dropped' if total.dropped_rows else 'left empty'}"
        )
    if total.unreadable_values:
        print(f"  {total.unreadable_values:,} value(s) for erased purposes or expired periods were not stored")
    if total.undated_rows:
        print(f"  {total.undated_rows:,} row(s) had no retention date and use keys that never expire")
    return 0


def cmd_decrypt(args) -> int:
    check_output(args.output)
    fc = _fc(args)
    total = Stats()
    with ChunkWriter(args.output) as w:
        for chunk in _chunks(args.input, args.chunk_size):
            w.write(fc.decrypt(chunk, role=args.role, audit_event=False))
            total.add(fc.last_stats)
    fc.record_decrypt(total, args.role, args.actor, args.purpose, str(args.input))
    print(f"decrypted {total.rows:,} rows as role '{args.role or 'default'}' -> {args.output}")
    if total.unreadable_values:
        print(
            f"  {total.unreadable_values:,} value(s) in {total.shredded_rows:,} row(s) belong to destroyed keys "
            "and stay empty"
        )
    return 0


def _verify_file(fc: Fincrypt, path: str, subjects: list[str], purpose: str | None, chunk: int) -> ShredReport:
    agg = None
    for c in _chunks(path, chunk):
        r = fc.verify_shred(c, subjects, purpose)
        if agg is None:
            agg = r
        else:
            agg.rows_found += r.rows_found
            agg.rows_still_decryptable += r.rows_still_decryptable
    return agg


def cmd_shred(args) -> int:
    fc = _fc(args)
    subs = _subjects(args)
    scope = f"the '{args.purpose}' keys" if args.purpose else "all keys"
    if not args.yes:
        print(
            f"This permanently destroys {scope} of {len(subs):,} subject(s). That data can never be recovered, "
            "from any file or backup."
        )
        if input("Type 'shred' to continue: ").strip() != "shred":
            print("cancelled")
            return 1
    held = [x for x in subs if fc.is_held(x)]
    r = fc.shred(subs, reason=args.reason or args.request_id or "", actor=args.actor, purpose=args.purpose)
    erased = [x for x in subs if x not in set(held)]  # held subjects are, correctly, still readable
    print(
        f"shredded {r.shredded:,}   already shredded {r.already_shredded:,}   never seen {r.unknown:,}   "
        f"on legal hold (not erased) {r.held:,}   keys destroyed {r.keys_destroyed:,}"
    )
    code = 0
    vers = {}
    for path in args.verify or []:
        rep = _verify_file(fc, path, erased, args.purpose, args.chunk_size)
        vers[path] = rep
        print(
            f"  verify {path}: {'PASS' if rep.ok else 'FAIL'} ({rep.rows_found:,} rows, "
            f"{rep.rows_still_decryptable:,} still decryptable)"
        )
        code = code or (0 if rep.ok else 1)
    if args.certificate:
        cert = fc.certificate(args.request_id or args.reason or "", subs, r, vers, args.include_ids, args.actor)
        Path(args.certificate).write_text(json.dumps(cert, indent=2) + "\n")
        print(f"  erasure certificate -> {args.certificate}")
    if r.held:
        print(f"  {r.held:,} subject(s) are under legal hold; release the hold to erase them")
    return code


def cmd_impact(args) -> int:
    fc = _fc(args)
    subs = _subjects(args)
    counts = {}
    for path in args.scan or []:
        n = 0
        for c in _chunks(path, args.chunk_size):
            n += fc.impact({path: c}, subs, args.purpose).rows_by_source[path]
        counts[path] = n
    rep = fc.impact({}, subs, args.purpose)
    rep.rows_by_source = counts
    if args.json:
        print(json.dumps(rep.as_dict(), indent=2))
        return 0
    print(f"dry run: shredding {len(subs):,} subject(s){f' (purpose {args.purpose})' if args.purpose else ''} would")
    print(
        f"  destroy {rep.keys_to_destroy:,} key(s): "
        + (", ".join(f"{p} {n}" for p, n in sorted(rep.keys_by_purpose.items())) or "-")
    )
    for path, n in counts.items():
        print(f"  make {n:,} row(s) unreadable in {path}")
    print(f"  erase columns: {', '.join(rep.columns_erased) or '-'}")
    if rep.columns_not_erased:
        print(f"  NOT erase:     {', '.join(rep.columns_not_erased)}")
    if rep.held:
        print(f"  skip {rep.held:,} subject(s) under legal hold")
    if rep.already_shredded or rep.unknown:
        print(f"  ({rep.already_shredded:,} already shredded, {rep.unknown:,} never seen)")
    print("nothing was changed")
    return 0


def cmd_hold(args) -> int:
    fc = _fc(args)
    subs = _subjects(args)
    if not args.reason:
        raise FincryptError("a legal hold needs --reason (e.g. the case or matter number)")
    fc.hold(subs, reason=args.reason, actor=args.actor)
    print(f"placed {len(subs):,} subject(s) under legal hold: {args.reason}")
    return 0


def cmd_release(args) -> int:
    fc = _fc(args)
    subs = _subjects(args)
    n = fc.release(subs, actor=args.actor, reason=args.reason or "")
    print(f"released {n:,} legal hold(s)")
    return 0


def cmd_holds(args) -> int:
    fc = _fc(args)
    for region, ks in fc.keystores.items():
        for h in ks.holds():
            when = time.strftime("%Y-%m-%d", time.localtime(h["placed_at"]))
            print(f"{region}\t{h['token']}\t{when}\t{h['actor'] or '-'}\t{h['reason']}")
    return 0


def cmd_expire(args) -> int:
    fc = _fc(args)
    before = args.before or (fc.policy.retention.cutoff() if fc.policy.retention else None)
    if not before:
        raise FincryptError("the policy has no retention section")
    if not args.yes:
        print(
            f"This permanently destroys every key for periods before {before}"
            f"{f' (purpose {args.purpose})' if args.purpose else ''}, except subjects under legal hold."
        )
        if input("Type 'expire' to continue: ").strip() != "expire":
            print("cancelled")
            return 1
    r = fc.expire(before, args.purpose, reason=args.reason or "", actor=args.actor)
    print(
        f"expired data before {r.before}: {r.keys_destroyed:,} key(s) destroyed, "
        f"{r.held_keys_kept:,} kept for subjects on legal hold"
    )
    return 0


def cmd_verify_shred(args) -> int:
    fc = _fc(args)
    rep = _verify_file(fc, args.input, _subjects(args), args.purpose, args.chunk_size)
    if args.json:
        print(json.dumps(rep.as_dict(), indent=2))
    else:
        print(
            f"{'PASS' if rep.ok else 'FAIL'}: {rep.rows_found:,} row(s) of {rep.subjects:,} subject(s) found, "
            f"{rep.rows_still_decryptable:,} still decryptable"
        )
        print(f"  erased columns:            {', '.join(rep.erased_columns) or '-'}")
        if rep.global_columns_still_readable:
            print(
                f"  still readable:            {', '.join(rep.global_columns_still_readable)}  "
                "(column-wide keys or other purposes are not erased)"
            )
        if rep.other_columns_in_clear:
            print(
                f"  not encrypted by policy:   {', '.join(rep.other_columns_in_clear)}  "
                "(make sure none of these hold personal data)"
            )
    return 0 if rep.ok else 1


def cmd_verify_certificate(args) -> int:
    fc = _fc(args)
    cert = json.loads(Path(args.path).read_text())
    ok = fc.verify_certificate(cert)
    print(
        ("VALID" if ok else "INVALID")
        + f": certificate {cert.get('request_id', '?')} issued {cert.get('issued_at', '?')}"
        + ("" if ok else " (changed after issue, or issued with another keystore)")
    )
    return 0 if ok else 1


def cmd_mask(args) -> int:
    from .mask import Masker

    check_output(args.output)
    key = bytes.fromhex(Path(args.key_file).read_text().strip()) if args.key_file else None
    m = Masker(_policy_path(args), key)
    n = 0
    with ChunkWriter(args.output) as w:
        for chunk in _chunks(args.input, args.chunk_size):
            w.write(m.mask(chunk))
    n = w.rows
    print(f"masked {n:,} rows -> {args.output}  (irreversible{'' if key else '; the key was thrown away'})")
    return 0


def cmd_rotate(args) -> int:
    fc = _fc(args)
    res = fc.rotate_master(actor=args.actor)
    results = res if isinstance(res, dict) else {"default": res}
    for region, r in results.items():
        if args.retire_old:
            for v in r.old_versions:
                fc.keystores[region].master.retire(v)
        print(f"{region}: re-wrapped {r.rewrapped:,} keys under master version {r.new_version} in {r.seconds:.2f}s")
    _save_masters(fc, args)
    print("no data files were touched")
    return 0


def cmd_status(args) -> int:
    fc = _fc(args)
    st = fc.stats()
    print(json.dumps(st if len(st) > 1 else next(iter(st.values())), indent=2))
    return 0


def cmd_tombstones(args) -> int:
    fc = _fc(args)
    if len(fc.keystores) > 1:
        raise FincryptError("export and apply the shred log per region keystore with the Python API")
    ks = fc.keystore
    if args.action == "export":
        n = ks.export_tombstones(args.path)
        print(f"wrote {n:,} shred and expiry records to {args.path}")
    else:
        r = ks.apply_tombstones(args.path)
        print(f"re-applied: keys destroyed {r.keys_destroyed:,}")
    return 0


def cmd_audit(args) -> int:
    ok, msg = audit.verify(args.path)
    print(("OK: " if ok else "TAMPERED: ") + msg)
    return 0 if ok else 1


# -- demo ------------------------------------------------------------------------------------
_DEMO_POLICY = """\
version: 1
subject: {column: customer_id, mode: tokenize}
columns:
  name:        {mode: randomized}
  ssn:         {mode: fpe}
  card_number: {mode: fpe, keep_first: 6, keep_last: 4, luhn: true}
  email:       {mode: deterministic, purpose: marketing}
  merchant_id: {mode: deterministic, scope: global}
retention: {date_column: txn_date, granularity: month, keep: 24}
roles:
  analyst: {default: hide, columns: {card_number: last4, email: full, merchant_id: full, name: full}}
  admin:   {default: full}
audit: {path: fincrypt-audit.jsonl}
"""


def _card(rnd: random.Random) -> str:
    from .cipher import luhn_valid

    body = "4" + "".join(str(rnd.randint(0, 9)) for _ in range(14))
    return next(body + c for c in "0123456789" if luhn_valid(body + c))


def cmd_demo(args) -> int:
    """End-to-end walkthrough in a temporary folder."""
    rnd = random.Random(7)
    work = Path(args.dir or tempfile.mkdtemp(prefix="fincrypt-demo-"))
    work.mkdir(parents=True, exist_ok=True)
    os.chdir(work)
    first = ["Ana", "Ben", "Chen", "Dev", "Eva", "Farah", "Gus", "Hana", "Ivan", "Jo"]
    rows = []
    for i in range(args.rows):
        cid = f"CUST-{1000 + i % 200}"
        y, m = rnd.choice([(2023, rnd.randint(1, 12)), (2024, rnd.randint(1, 12)), (2025, rnd.randint(1, 12))])
        rows.append({
            "txn_id": str(i), "txn_date": f"{y}-{m:02d}-{rnd.randint(1, 28):02d}", "customer_id": cid,
            "name": rnd.choice(first),
            "ssn": f"{rnd.randint(100, 665)}-{rnd.randint(10, 99)}-{rnd.randint(1000, 9999)}",
            "card_number": _card(rnd), "email": f"{cid.lower()}@example.com",
            "merchant_id": f"M{rnd.randint(1, 30)}", "amount": f"{rnd.uniform(5, 900):.2f}",
        })  # fmt: skip
    write_table(rows, "transactions.csv")
    Path(DEFAULT_POLICY).write_text(_DEMO_POLICY)
    Keystore.create(DEFAULT_KEYSTORE, DEFAULT_MASTER).close()
    fc = _fc(argparse.Namespace(keystore=None, master=None, policy=None, audit=None))
    print(f"fincrypt {__version__} demo in {work}\n")
    t = time.time()
    enc = fc.encrypt(read_table("transactions.csv"))
    write_table(enc, "transactions.enc.csv")
    print(
        f" 1. encrypted {len(rows):,} rows of {fc.last_stats.subjects} customers in {time.time() - t:.2f}s "
        f"({fc.last_stats.new_keys} keys: one per customer, purpose and month)"
    )
    print(f"      before: {rows[0]['customer_id']}  {rows[0]['ssn']}  {rows[0]['card_number']}  {rows[0]['email']}")
    e0 = enc[0]
    print(f"      after:  {e0['customer_id'][:16]}…  {e0['ssn']}  {e0['card_number']}  {e0['email'][:18]}…")
    again = fc.encrypt(enc)
    print(
        f" 2. ran encrypt again on the output: {fc.last_stats.already_encrypted_values:,} values recognised as "
        f"encrypted, {sum(1 for a, b in zip(again, enc, strict=True) if a != b)} rows changed"
    )
    victim, held, opted = rows[0]["customer_id"], rows[1]["customer_id"], rows[2]["customer_id"]
    fc.hold([held], reason="litigation #77")
    imp = fc.impact({"transactions.enc.csv": enc}, [victim, held])
    print(
        f" 3. dry run for {victim} and {held}: {imp.rows_by_source['transactions.enc.csv']} rows, "
        f"{imp.keys_to_destroy} keys would be destroyed, {imp.held} subject skipped (legal hold)"
    )
    r = fc.shred([victim, held], reason="GDPR #881")
    rep = fc.verify_shred(enc, [victim])
    cert = fc.certificate("GDPR #881", [victim, held], r, {"transactions.enc.csv": rep})
    Path("erasure-certificate.json").write_text(json.dumps(cert, indent=2))
    print(
        f" 4. shredded {victim}: {r.keys_destroyed} keys destroyed, verify {'PASS' if rep.ok else 'FAIL'}; "
        f"{held} kept (legal hold); signed certificate -> erasure-certificate.json"
    )
    fc.shred([opted], reason="marketing opt-out", purpose="marketing")
    dec = fc.decrypt(enc, role="admin", purpose="demo")
    mine = [d for d, o in zip(dec, rows, strict=True) if o["customer_id"] == opted]
    print(
        f" 5. erased only {opted}'s marketing data: email gone in {sum(1 for d in mine if d['email'] is None)} rows, "
        f"SSN and card still readable in {sum(1 for d in mine if d['ssn'])}"
    )
    ex = fc.expire("2024-01", reason="retention")
    dec = fc.decrypt(enc, role="admin", purpose="demo")
    old = [d for d, o in zip(dec, rows, strict=True) if o["txn_date"] < "2024-01" and o["customer_id"] != held]
    print(
        f" 6. expired everything before 2024-01: {ex.keys_destroyed} keys destroyed, "
        f"{sum(1 for d in old if d['ssn'] is None)} of {len(old)} old rows unreadable, "
        f"{ex.held_keys_kept} keys kept for the customer on legal hold"
    )
    res = fc.rotate_master()
    fc.keystore.master.save(DEFAULT_MASTER)
    print(
        f" 7. rotated the master key: re-wrapped {res.rewrapped} keys in {res.seconds:.2f}s without touching the data"
    )
    print(
        f" 8. certificate signature valid: {fc.verify_certificate(cert)}; audit log: {audit.verify(fc.audit_path)[1]}"
    )
    return 0


# -- parser ----------------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fincrypt", description="Field-level encryption with crypto-shredding.")
    p.add_argument("--version", action="version", version=f"fincrypt {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, chunks=False):
        sp.add_argument("--keystore", help=f"keystore file (default $FINCRYPT_KEYSTORE or {DEFAULT_KEYSTORE})")
        sp.add_argument("--master", help=f"master key file (default {DEFAULT_MASTER}, or $FINCRYPT_MASTER_KEY)")
        sp.add_argument("--policy", help=f"policy YAML (default $FINCRYPT_POLICY or {DEFAULT_POLICY})")
        sp.add_argument("--audit", help="audit log path (overrides the policy)")
        sp.add_argument("--actor", help="who is doing this (default: OS user); written to the audit log")
        if chunks:
            sp.add_argument(
                "--chunk-size",
                type=int,
                default=DEFAULT_CHUNK,
                help=f"rows per chunk for large files (default {DEFAULT_CHUNK:,}; 0 = whole file)",
            )
        return sp

    def ids(sp):
        sp.add_argument("subjects", nargs="*", help="subject ids")
        sp.add_argument("--file", help="file with one subject id per line")

    sp = sub.add_parser("init", help="create a keystore, a master key and an example policy")
    sp.add_argument("--keystore")
    sp.add_argument("--master")
    sp.add_argument("--policy")
    sp.add_argument("--kms-key-id", help="protect the master key with this AWS KMS key (ARN, id or alias)")
    sp.set_defaults(fn=cmd_init)

    sp = common(sub.add_parser("encrypt", help="encrypt a CSV, TSV, JSON Lines or Parquet file"), chunks=True)
    sp.add_argument("input")
    sp.add_argument("output")
    sp.set_defaults(fn=cmd_encrypt)

    sp = common(sub.add_parser("decrypt", help="decrypt a file for a role (audited)"), chunks=True)
    sp.add_argument("input")
    sp.add_argument("output")
    sp.add_argument("--role")
    sp.add_argument("--purpose", help="why the data is decrypted (written to the audit log)")
    sp.set_defaults(fn=cmd_decrypt)

    sp = common(sub.add_parser("shred", help="destroy subjects' keys (irreversible)"), chunks=True)
    ids(sp)
    sp.add_argument("--purpose", help="destroy only this purpose's keys (e.g. marketing)")
    sp.add_argument("--reason", help="written to the audit log")
    sp.add_argument("--request-id", help="erasure request id for the certificate")
    sp.add_argument("--verify", nargs="+", metavar="FILE", help="verify these files afterwards")
    sp.add_argument("--certificate", metavar="PATH", help="write a signed erasure certificate (JSON)")
    sp.add_argument("--include-ids", action="store_true", help="put subject ids (not tokens) in the certificate")
    sp.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    sp.set_defaults(fn=cmd_shred)

    sp = common(sub.add_parser("impact", help="dry run: what shredding subjects would destroy"), chunks=True)
    ids(sp)
    sp.add_argument("--scan", nargs="+", metavar="FILE", help="files to count the subjects' rows in")
    sp.add_argument("--purpose")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_impact)

    sp = common(sub.add_parser("hold", help="place subjects under legal hold (blocks shredding and expiry)"))
    ids(sp)
    sp.add_argument("--reason", help="case or matter number (required)")
    sp.set_defaults(fn=cmd_hold)

    sp = common(sub.add_parser("release", help="lift legal holds"))
    ids(sp)
    sp.add_argument("--reason")
    sp.set_defaults(fn=cmd_release)

    sp = common(sub.add_parser("holds", help="list legal holds"))
    sp.set_defaults(fn=cmd_holds)

    sp = common(sub.add_parser("expire", help="destroy keys of periods older than the retention period"))
    sp.add_argument("--before", help="first period to keep, e.g. 2019-12 (default: from retention.keep)")
    sp.add_argument("--purpose")
    sp.add_argument("--reason")
    sp.add_argument("-y", "--yes", action="store_true")
    sp.set_defaults(fn=cmd_expire)

    sp = common(sub.add_parser("verify-shred", help="prove shredded subjects' rows can't be decrypted"), chunks=True)
    sp.add_argument("input")
    ids(sp)
    sp.add_argument("--purpose")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_verify_shred)

    sp = common(sub.add_parser("verify-certificate", help="check an erasure certificate's signature"))
    sp.add_argument("path")
    sp.set_defaults(fn=cmd_verify_certificate)

    sp = sub.add_parser("mask", help="make realistic, irreversible test data")
    sp.add_argument("input")
    sp.add_argument("output")
    sp.add_argument("--policy")
    sp.add_argument("--key-file", help="hex 32-byte key, to mask consistently across runs and tables")
    sp.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK)
    sp.set_defaults(fn=cmd_mask)

    sp = common(sub.add_parser("rotate-master", help="re-wrap all keys under a new master key (data untouched)"))
    sp.add_argument("--retire-old", action="store_true", help="drop old master versions from the key file")
    sp.set_defaults(fn=cmd_rotate)

    sp = common(sub.add_parser("status", help="keystore statistics"))
    sp.set_defaults(fn=cmd_status)

    sp = common(sub.add_parser("tombstones", help="export or re-apply the shred log (for backup restores)"))
    sp.add_argument("action", choices=["export", "apply"])
    sp.add_argument("path")
    sp.set_defaults(fn=cmd_tombstones)

    sp = sub.add_parser("verify-audit", help="check the audit log's hash chain")
    sp.add_argument("path", nargs="?", default="fincrypt-audit.jsonl")
    sp.set_defaults(fn=cmd_audit)

    sp = sub.add_parser("demo", help="run an end-to-end demo in a temporary folder")
    sp.add_argument("--rows", type=int, default=5000)
    sp.add_argument("--dir")
    sp.set_defaults(fn=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (FincryptError, FileNotFoundError, ValueError) as e:
        print(f"fincrypt: error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
