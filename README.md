<div align="center">

# 🔐 fincrypt

### Erase a customer from every file, backup and training set by destroying one key.

**Field-level encryption for data and ML pipelines, with per-customer keys and crypto-shredding.**

[![CI](https://github.com/vasukoduri/fincrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/vasukoduri/fincrypt/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/fincrypt)](https://pypi.org/project/fincrypt/)
[![Downloads](https://static.pepy.tech/badge/fincrypt/month)](https://pepy.tech/project/fincrypt)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/vasukoduri/fincrypt/blob/main/notebooks/quickstart.ipynb)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-Apache%202.0-2ea44f)
![FF1](https://img.shields.io/badge/FPE-NIST%20SP%20800--38G%20FF1-orange)

[Try it](#-try-it-in-30-seconds) •
[Quick start](#-quick-start) •
[How it works](#-how-crypto-shredding-works) •
[Policy](#%EF%B8%8F-the-policy-file) •
[Modes](#-encryption-modes) •
[Erasure](#%EF%B8%8F-erasure-workflows) •
[Pipelines](#-pipelines-large-files-kafka-and-test-data) •
[Keys](#-key-management) •
[Python API](#-python-api) •
[Security](#%EF%B8%8F-security-design-and-limits)

</div>

---

## ⚡ Try it in 30 seconds

```bash
pip install fincrypt
fincrypt demo
```

<p align="center"><img src="docs/demo.gif" alt="fincrypt encrypting, shredding, expiring and verifying customer data" width="860"></p>

No setup: the demo creates a keystore and sample data in a temporary folder. Prefer a notebook? [Open the quick start in Google Colab](https://colab.research.google.com/github/vasukoduri/fincrypt/blob/main/notebooks/quickstart.ipynb).

---

## 📌 The problem

A customer asks you to delete their data. Their SSN, card number and email are in:

- 🗄️ the raw landing zone, as Parquet files written every night for three years
- 📦 the warehouse, the feature store and two teams' extracts
- 📨 Kafka topics with compaction and unlimited retention
- 🧠 the training sets of four models, each versioned and kept for audit
- 💾 backups and snapshots of all of the above, some of them immutable

Finding and rewriting every copy is slow, error-prone and often impossible: immutable backups, topics
and model lineage stores can't be edited.

**fincrypt takes the opposite approach.** Each customer's sensitive fields are encrypted with **that
customer's own key**. To erase the customer, you destroy the key. Every copy of their data, in every file,
topic and backup, becomes permanently unreadable at once, and nothing else changes.

```text
before   CUST-1042  512-34-8876  4111 1111 1111 1111  anika@example.com
stored   sub_qcnj…  214-63-4584  4111 1127 7268 1111  fc1d:rxlE9htft19DOz…
shred    fincrypt shred CUST-1042 --reason "GDPR request #881"
after    every row of CUST-1042, in every copy: unreadable. Everyone else: unchanged.
```

Real erasure is rarely all-or-nothing, so fincrypt also handles the cases banks actually face: customers
under **legal hold**, erasing **marketing data while keeping records the law requires**, **retention
periods** that should expire on schedule, **proof** for the regulator, and keys that must stay **in the
customer's region**.

---

## ✨ Features

| | Feature | What it gives you |
|---|---|---|
| 🗝️ | **Crypto-shredding** | One key per customer. `shred` destroys it with SQLite secure delete and blocks it from ever being re-created. |
| 🎯 | **Purpose-based erasure** | Separate keys per purpose: erase a customer's marketing data and keep KYC and transaction records. |
| ⏳ | **Retention expiry** | Keys per month or year: `fincrypt expire` destroys everything older than 7 years (or your period) in one step. |
| ⚖️ | **Legal holds** | Customers under litigation or regulatory hold can't be shredded or expired until the hold is lifted. |
| 🔍 | **Dry run** | `fincrypt impact` shows the rows, keys and columns a shred would affect, without changing anything. |
| 📜 | **Erasure certificates** | A signed JSON record of what was destroyed, when, why, and the verification results. |
| 🔁 | **Safe reruns** | Already-encrypted values are recognised and skipped, so pipeline retries never double-encrypt. |
| 🔢 | **Format-preserving encryption** | NIST FF1 keeps card numbers 16 digits, the BIN and last 4, and Luhn-valid. |
| 👥 | **Role-based decryption** | Full values, last 4 digits, a mask, nothing, or ciphertext, per role and column. |
| 📦 | **Files larger than memory** | CSV, JSON Lines and Parquet processed in chunks. |
| 📨 | **Kafka serializers** | Encrypt messages on produce, decrypt on consume, shred customers out of compacted topics. |
| 🧪 | **Safe test data** | `fincrypt mask` makes realistic, irreversible copies for dev and QA. |
| ☁️ | **AWS KMS** | The master key file holds only KMS-encrypted keys. |
| 🌍 | **Data residency** | EU customers' keys stay in the EU keystore, US customers' in the US one. |
| 🔄 | **Master-key rotation** | Re-wraps every key in a fraction of a second without touching data files. |
| 🧾 | **Tamper-evident audit log** | Every decrypt, shred, hold, expiry and rotation, hash-chained. |

Works with **pandas, polars, PyArrow**, lists of dicts, and **CSV, TSV, JSON Lines and Parquet** files.
The core depends only on `cryptography` and `PyYAML`.

---

## 🤔 How is fincrypt different?

| Tool | What it does | How fincrypt relates |
|---|---|---|
| [Parquet modular encryption](https://arrow.apache.org/docs/python/parquet.html#parquet-modular-encryption-columnar-encryption) | Encrypts Parquet columns with column keys | Protects one file format with keys per column. fincrypt encrypts values with keys per *customer*, so they stay protected in any format and can be erased one customer at a time. |
| [CryptPandas](https://pypi.org/project/CryptPandas/) | Encrypts a whole DataFrame with a password | fincrypt encrypts only sensitive fields, so the rest of the data stays usable and joinable. |
| [HashiCorp Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit), cloud KMS | Encryption as a service | Building blocks. fincrypt adds per-customer keys, crypto-shredding with proof, legal holds, retention, format-preserving encryption and DataFrame policies, and can use AWS KMS for its master key. |

---

## 🚀 Quick start

```bash
pip install fincrypt              # core: CSV and JSON Lines
pip install "fincrypt[all]"       # + pandas, polars, Parquet and AWS KMS
```

### See the whole lifecycle in seconds

```bash
fincrypt demo
```

```text
 1. encrypted 5,000 rows of 200 customers in 1.61s (7308 keys: one per customer, purpose and month)
      before: CUST-1000  648-22-6991  4908301661318607  cust-1000@example.com
      after:  sub_dn4zcnrab4yd…  086-79-2163  4908301844078607  fc1d:B0VwGKJdsDv1U…
 2. ran encrypt again on the output: 25,000 values recognised as encrypted, 0 rows changed
 3. dry run for CUST-1000 and CUST-1001: 25 rows, 36 keys would be destroyed, 1 subject skipped (legal hold)
 4. shredded CUST-1000: 36 keys destroyed, verify PASS; CUST-1001 kept (legal hold); signed certificate -> erasure-certificate.json
 5. erased only CUST-1002's marketing data: email gone in 25 rows, SSN and card still readable in 25
 6. expired everything before 2024-01: 2374 keys destroyed, 1619 of 1619 old rows unreadable, 10 keys kept for the customer on legal hold
 7. rotated the master key: re-wrapped 4880 keys in 0.04s without touching the data
 8. certificate signature valid: True; audit log: 8 entries, chain intact
```

### Use it on your data

```bash
fincrypt init                                   # keystore, master key and an example policy
# edit fincrypt-policy.yaml so the column names match your data
fincrypt encrypt transactions.parquet transactions.enc.parquet
fincrypt decrypt transactions.enc.parquet out.parquet --role fraud_analyst --purpose "case 4471"
fincrypt impact CUST-1042 --scan transactions.enc.parquet
fincrypt shred CUST-1042 --request-id "GDPR #881" --verify transactions.enc.parquet --certificate cert.json
```

---

## 🧠 How crypto-shredding works

```text
                     master key (KEK)  ── in a file, an env variable, or protected by AWS KMS
                           │ wraps
         ┌─────────────────┼──────────────────────┐
   CUST-1042 / default  CUST-1042 / marketing  CUST-1042 / default / 2019-03   ← one random data key per
         │                                                                      customer, purpose and period
         │ derives (HKDF)
   ┌─────┼──────────┬──────────┐
  AES-GCM  AES-SIV   FF1     HMAC                       ← one sub-key per encryption mode
   │        │         │        │
 notes    email   ssn, card  phone                      ← each value bound to its column
```

1. **Each customer gets random 256-bit data keys**, stored only wrapped (encrypted) under the master key,
   in a small SQLite keystore. The customer id itself is never stored, only an HMAC token.
2. **Each field is encrypted with a sub-key** derived for its mode and bound to its column name, so a
   ciphertext copied into another column fails authentication instead of decrypting to the wrong thing.
3. **Shredding deletes the wrapped keys.** SQLite `secure_delete` overwrites them, `VACUUM` rebuilds the
   file, and a tombstone makes sure the customer never gets a new key. Ciphertexts everywhere are now
   just random bytes.
4. **Every encrypted row carries a `_fincrypt` marker** listing what is encrypted in it, so reruns skip
   what's done and adding a column to the policy later encrypts only that column.

---

## ⚙️ The policy file

```yaml
version: 1

subject:                      # whose data is in each row; each subject gets its own keys
  column: customer_id
  mode: tokenize              # tokenize (one-way pseudonym) | encrypt (reversible) | keep (left as is)

columns:
  ssn:         {mode: fpe}                                        # 512-34-8876 -> 223-90-8732
  card_number: {mode: fpe, keep_first: 6, keep_last: 4, luhn: true}
  email:       {mode: deterministic}                              # same value, same ciphertext: joins work
  phone:       {mode: hmac}                                       # one-way token
  notes:       {mode: randomized}                                 # strongest; no equality leaks
  merchant_id: {mode: deterministic, scope: global}               # one column-wide key: joins across customers,
                                                                  # but NOT erased by shredding
  marketing_opt_in: {mode: randomized, purpose: marketing}        # own key per purpose: erase marketing
                                                                  # data alone, keep what the law requires

retention:                    # optional: keys per period, so old data expires by destroying old keys
  date_column: txn_date       # must stay unencrypted
  granularity: month          # month | year
  keep: 84                    # periods to keep (84 months = 7 years)

residency:                    # optional: keep each customer's keys in their region's keystore
  column: country             # must stay unencrypted
  regions: {EU: [DE, FR, IE, NL], US: [US]}
  default: US
  keystores:
    EU: {keystore: keys-eu.db, master: master-eu.json}
    US: {keystore: keys-us.db, master: master-us.json}

on_invalid: randomize         # fpe values that don't fit the format: randomize | error
on_shredded: error            # new rows for an already-shredded subject: error | drop | null
on_missing_subject: error     # rows with no subject id: error | global

roles:                        # what each role sees when decrypting
  fraud_analyst:
    default: hide             # full | hide | mask | last4 | ciphertext
    columns: {card_number: last4, email: full, merchant_id: full}
  support:
    default: mask
    columns: {email: full}
  data_scientist:
    default: ciphertext       # train on deterministic ciphertexts without seeing raw values
  admin:
    default: full

audit:
  path: fincrypt-audit.jsonl  # every decrypt, shred, hold, expiry and rotation is logged (hash-chained)
```

`fincrypt init` writes an example with `retention` and `residency` commented out; both are optional.

---

## 🔑 Encryption modes

| Mode | Example output | Equal inputs give | Reversible | Use it for |
|---|---|---|:---:|---|
| `randomized` | `fc1r:1lAz5-cxz7-VtLh…` (AES-256-GCM) | different outputs | ✅ | free text, notes, anything you never join on |
| `deterministic` | `fc1d:rxlE9htft19DOz…` (AES-SIV) | the same output | ✅ | emails, account ids: joins, `GROUP BY`, dedup |
| `fpe` | `214-63-4584` (FF1) | the same output | ✅ | SSNs, card and account numbers in fixed-format columns |
| `hmac` | `fc1h:UvKRRgCTPocQ…` (HMAC-SHA256) | the same output | ❌ | phone numbers and ids you only need to match |

- **Types survive.** `randomized` and `deterministic` record the Python type, so ints, floats, decimals,
  dates, datetimes and booleans come back as the same type.
- **Malformed values are never left in clear text.** With `on_invalid: randomize` (the default), an `fpe`
  value that doesn't fit (such as `N/A`) is encrypted with `randomized` instead, and still decrypts.
- **FPE follows NIST's minimum domain.** At least 6 digits must be encrypted (SP 800-38G Rev. 1 requires a
  domain of one million or more). A 15-digit Amex that keeps 6 + 4 digits leaves only 5, so it falls back
  to `randomized`.
- **Scope.** `scope: subject` (the default) uses the customer's key and is erased by shredding.
  `scope: global` uses one column-wide key so values join *across* customers, but shredding does not erase
  them. Reports list these columns so nothing is erased by assumption.

---

## 🗑️ Erasure workflows

### 1. Check the impact first (dry run)

```bash
fincrypt impact CUST-1003 CUST-1001 --scan transactions.enc.csv
```

```text
dry run: shredding 2 subject(s) would
  destroy 26 key(s): default 13, marketing 13
  make 25 row(s) unreadable in transactions.enc.csv
  erase columns: name, ssn, card_number, email
  NOT erase:     merchant_id
  skip 1 subject(s) under legal hold
nothing was changed
```

(From the demo data: CUST-1001 is under legal hold, and keys are per customer, purpose and month.)

### 2. Shred, verify and certify in one step

```bash
fincrypt shred CUST-1042 --request-id "GDPR #881" \
    --verify lake/transactions.parquet training_set.parquet \
    --certificate erasure-GDPR-881.json
fincrypt verify-certificate erasure-GDPR-881.json      # VALID, or INVALID if anyone changed it
```

The certificate records the request id, time, operator, keys destroyed, customers skipped because of a
legal hold, each file's verification result, and the columns shredding doesn't cover. It is signed with a
key from the keystore, and customer ids are replaced by tokens unless you pass `--include-ids`.

`verify-shred` and `shred --verify` exit with code `1` if any row can still be decrypted, so they can gate
a deletion workflow.

### 3. Legal holds

```bash
fincrypt hold CUST-2001 --reason "litigation #77"
fincrypt holds                                  # list them
fincrypt release CUST-2001                      # any postponed retention expiry applies now
```

A customer under hold is skipped by `shred` and `expire` (and reported), so an erasure request can't
destroy evidence a court or regulator requires you to keep.

### 4. Erase one purpose, keep the rest

```yaml
columns:
  email:          {mode: deterministic, purpose: marketing}
  marketing_prefs: {mode: randomized,   purpose: marketing}
  ssn:            {mode: fpe}                               # purpose "default": KYC, kept
```

```bash
fincrypt shred CUST-1042 --purpose marketing --reason "marketing opt-out"
```

Only the customer's marketing key is destroyed. Their SSN and transactions stay readable, and new
marketing data for them is never stored again.

### 5. Retention: expire old data on schedule

With `retention` in the policy, every customer gets a key per month (or year). Run this on a schedule:

```bash
fincrypt expire -y                     # destroys keys older than retention.keep (e.g. 84 months)
fincrypt expire --before 2019-12 -y    # or an explicit cutoff
```

Data older than the cutoff becomes unreadable in every file and backup at once, except for customers
under legal hold. Late-arriving data for an expired period is never given a key. Monthly keys mean up to
one key per customer per month, so use `granularity: year` if you have millions of customers.

### Backups of the keystore

A keystore backup taken before a shred still contains the key. Keep the shred log with your backups, and
re-apply it after any restore:

```bash
fincrypt tombstones export shred-log.jsonl     # tokens and expiry cutoffs only, no keys or customer ids
# ... restore an older keystore backup ...
fincrypt tombstones apply shred-log.jsonl      # everything erased since is erased again
```

---

## 📦 Pipelines: large files, Kafka and test data

### Files larger than memory

`encrypt`, `decrypt`, `mask` and `verify-shred` read and write in chunks of 100,000 rows by default, so a
50 GB Parquet or CSV file runs in constant memory:

```bash
fincrypt encrypt big.parquet big.enc.parquet --chunk-size 250000
fincrypt decrypt big.enc.parquet out.parquet --role analyst --chunk-size 0     # 0 = whole file at once
```

A chunked decrypt still writes a single audit entry for the whole file.

### Safe reruns

Each encrypted row carries a `_fincrypt` column such as `1:card_number,email,ssn`. Running `encrypt` on
data that is already encrypted changes nothing, and after adding a column to the policy, rerunning
`encrypt` on old output encrypts only the new column. `decrypt` removes the marker.

### Kafka

```python
from fincrypt.kafka import DecryptingDeserializer, EncryptingSerializer, subject_key

# confluent-kafka
producer = SerializingProducer({
    "bootstrap.servers": "broker:9092",
    "key.serializer": lambda rec, ctx: subject_key(fc, rec),   # customer token: same partition, compaction works
    "value.serializer": EncryptingSerializer(fc),
})

# kafka-python
consumer = KafkaConsumer("payments", value_deserializer=DecryptingDeserializer(fc, role="fraud_analyst"))
```

Messages in compacted or long-retention topics can't be edited, but once a customer is shredded their
fields in every message, replica and consumer copy read as `None`. Decrypts are audited in batches
(one entry per 10,000 messages by default). The serializers are plain callables, so fincrypt doesn't
depend on any Kafka client.

### Realistic test data

```bash
fincrypt mask production-extract.csv test-data.csv
```

SSNs and cards keep their format (and BIN, last 4 and Luhn validity if the policy keeps them), emails stay
emails, and the same input always gives the same output within a run, so joins between masked tables
still work. The masking key is thrown away, so the copy can't be reversed. Pass `--key-file` with a
32-byte hex key to mask several tables consistently.

---

## 🔐 Key management

### Where the master key lives

| Option | How |
|---|---|
| Key file | Created by `fincrypt init` with mode `600`. Keep it away from the data and out of git. |
| Environment variable | `FINCRYPT_MASTER_KEY` = base64 of 32 random bytes |
| **AWS KMS** | `fincrypt init --kms-key-id arn:aws:kms:…`. The key file then holds only KMS-encrypted master keys. |
| Another KMS or an HSM | Subclass `MasterKeys` and override `wrap` and `unwrap` |

With AWS KMS (`pip install "fincrypt[aws]"`), fincrypt asks KMS to decrypt the master key once when it
starts, not once per customer, so there's no throttling or per-customer cost. Revoking the process's
`kms:Decrypt` permission locks the keystore. The IAM role needs `kms:GenerateDataKey` and `kms:Decrypt`.

### Data residency

With `residency` in the policy, each customer's keys live only in their region's keystore (and under that
region's master key). `shred` and `hold` act on every region, so a customer who moved is still erased
everywhere. The CLI opens the keystores listed in the policy; in Python, pass a dict:

```python
fc = Fincrypt(policy, {"EU": Keystore.open("keys-eu.db", "master-eu.json"),
                       "US": Keystore.open("keys-us.db", "master-us.json")})
# or simply: fc = Fincrypt.open("fincrypt-policy.yaml")
```

### Rotating the master key

```bash
fincrypt rotate-master --retire-old
```

Every customer key is re-wrapped under a new master key version. **No data file is touched**: the data keys
don't change, only the envelope around them. With AWS KMS a new KMS data key is generated.

### Audit log

Every `decrypt`, `shred`, `hold`, `release`, `expire`, certificate and rotation appends a line like:

```json
{"event":"decrypt","actor":"vasu","role":"fraud_analyst","purpose":"case 4471","rows":5000,"subjects":200,
 "unreadable_values":25,"columns":{"card_number":"last4","email":"full","ssn":"hide"},"policy":"7f3c…",
 "prev":"9a1e…","hash":"c04d…","ts":1798173774.71}
```

Each line holds the hash of the previous one. `fincrypt verify-audit` finds any line that was edited,
removed or reordered. Customer ids are never logged, only counts and pseudonymous tokens.

---

## 🐍 Python API

```python
import pandas as pd
from fincrypt import Fincrypt

fc = Fincrypt.open("fincrypt-policy.yaml", "fincrypt-keys.db", "fincrypt-master.json")

safe = fc.encrypt(pd.read_parquet("transactions.parquet"))   # same type back: pandas, polars, PyArrow, rows
safe.to_parquet("transactions.enc.parquet")
print(fc.last_stats)                                         # rows, new_keys, already_encrypted_values, ...

view = fc.decrypt(safe, role="fraud_analyst", actor="vasu", purpose="case 4471")

fc.hold(["CUST-2001"], reason="litigation #77")
print(fc.impact({"lake": safe}, ["CUST-1042", "CUST-2001"]))   # dry run
result = fc.shred(["CUST-1042", "CUST-2001"], reason="GDPR #881")
report = fc.verify_shred(safe, ["CUST-1042"])
cert = fc.certificate("GDPR #881", ["CUST-1042"], result, {"lake": report})
assert report.ok and fc.verify_certificate(cert)

fc.shred(["CUST-3150"], purpose="marketing")   # erase one purpose only
fc.expire("2019-12")                           # retention: destroy keys of older periods
fc.rotate_master()
```

<details>
<summary><b>🔢 Using the ciphers and masking directly</b></summary>

```python
from fincrypt import FF1, FieldCipher, Keystore
from fincrypt.mask import Masker

FF1(bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")).encrypt("0123456789")   # '2433477484' (NIST sample)

ks = Keystore.open("fincrypt-keys.db", "fincrypt-master.json")
tok = ks.token("CUST-1042")
keys = ks.keys_for([tok], create=True)[tok]
card = FieldCipher("card_number", "fpe", keep_first=6, keep_last=4, luhn=True)
card.encrypt(keys, "4111111111111111")    # '4111112772681111': same BIN and last 4, still Luhn-valid

test_rows = Masker("fincrypt-policy.yaml").mask(rows)
```

</details>

---

## 🧩 Works with grimescan and finleak

| Step | Library | Question it answers |
|---|---|---|
| **Find** | [grimescan](https://github.com/vasukoduri/grimescan) | Which columns hold SSNs, cards and other personal data, including the ones nobody labelled? |
| **Protect and erase** | **fincrypt** | Encrypt them per customer, and erase a customer on request. |
| **Verify** | [finleak](https://github.com/vasukoduri/finleak) | Does a model or chatbot built on this data still leak anything? |

---

## ⚡ Performance

Measured on a 2-core cloud VM with Python 3.13, 100,000 values per mode, keys cached:

| Mode | Encrypt | Decrypt |
|---|---:|---:|
| `randomized` | 121,000 values/s | 194,000 values/s |
| `deterministic` | 104,000 values/s | 167,000 values/s |
| `hmac` | 114,000 values/s | n/a (one-way) |
| `fpe` (SSN) | 30,000 values/s | 32,000 values/s |
| `fpe` card with Luhn | 4,500 values/s | 4,600 values/s |

- Rerunning `encrypt` on 100,000 already-encrypted rows takes 0.5 s (everything is skipped).
- Shredding 1,000 customers takes about 0.04 s; expiring 48,000 period keys about 0.6 s; rotating the master
  key over 19,000 keys about 0.15 s.
- Creating keys is the main cost of a first run: about 10,000 new keys per second.
- Luhn-valid card encryption repeats FF1 until the result passes Luhn ("cycle walking", about 10 times on
  average). Turn `luhn` off if your schema doesn't check it.

---

## 🛡️ Security design and limits

**What it uses:** AES-256-GCM, AES-SIV (RFC 5297), FF1 (NIST SP 800-38G) with AES-256, HMAC-SHA256 and
HKDF-SHA256, all through the [`cryptography`](https://cryptography.io) library. FF1 is checked against the
NIST sample vectors in the test suite.

**What crypto-shredding does *not* cover**, which you should know before relying on it:

- **Copies made before encryption, or after decryption.** Raw landing files, a decrypted CSV someone
  exported, or a model trained on decrypted values are outside fincrypt's reach. Encrypt at ingestion,
  and train on ciphertext (the `ciphertext` role view) where you can.
- **Global-scope columns** (`scope: global`) are shared by all customers and are not erased. Reports and
  certificates list them.
- **Pseudonymous tokens remain.** After shredding, the customer's rows still carry the same `sub_…` token,
  so they stay linkable to each other (not to the person). Drop those rows if linkability matters.
- **Deterministic and FPE modes leak equality** (equal values look equal), and FPE leaks length and
  format. Use `randomized` for anything you don't need to join or validate.
- **Physical storage.** SQLite secure delete and `VACUUM` overwrite keys in the file, but SSDs and
  copy-on-write file systems may keep old blocks. Put the keystore on an encrypted volume, or use AWS KMS,
  so leftover blocks are useless.
- **Keystore backups** taken before a shred still contain the key: re-apply the shred log after any
  restore.
- **Losing the master key loses all data.** Back it up as carefully as you protect it.
- **Integrations tested without live services.** The AWS KMS provider is tested against a stand-in for the
  boto3 client, and the Kafka serializers with in-memory messages. Test them in your own environment
  before production use.

fincrypt is alpha software (0.x). Have your security team review the design before using it for regulated
data.

---

## 🧰 CLI cheat sheet

| Command | What it does |
|---|---|
| `fincrypt init [--kms-key-id ARN]` | Create a keystore, a master key and an example policy |
| `fincrypt encrypt IN OUT [--chunk-size N]` | Encrypt a CSV, TSV, JSON Lines or Parquet file; safe to rerun |
| `fincrypt decrypt IN OUT --role R [--purpose P]` | Decrypt for a role; audited |
| `fincrypt impact ID… --scan FILE…` | Dry run: rows, keys and columns a shred would affect |
| `fincrypt shred ID… [--purpose P] [--verify FILE…] [--certificate PATH]` | Destroy keys (irreversible); verify and certify |
| `fincrypt verify-shred FILE ID… [--purpose P]` | Prove those customers' rows can't be decrypted; exit 1 if any can |
| `fincrypt verify-certificate PATH` | Check an erasure certificate's signature |
| `fincrypt hold ID… --reason R` / `release ID…` / `holds` | Legal holds |
| `fincrypt expire [--before PERIOD]` | Destroy keys older than the retention period |
| `fincrypt mask IN OUT [--key-file F]` | Realistic, irreversible test data |
| `fincrypt rotate-master [--retire-old]` | Re-wrap all keys under a new master key |
| `fincrypt tombstones export\|apply PATH` | Save or re-apply the shred log (for backup restores) |
| `fincrypt verify-audit [PATH]` | Check the audit log's hash chain |
| `fincrypt status` | Keystore statistics |
| `fincrypt demo` | End-to-end walkthrough in a temporary folder |

Paths default to `fincrypt-keys.db`, `fincrypt-master.json` and `fincrypt-policy.yaml`, or
`$FINCRYPT_KEYSTORE`, `$FINCRYPT_MASTER_FILE` / `$FINCRYPT_MASTER_KEY` and `$FINCRYPT_POLICY`.

---

## ❓ FAQ

<details>
<summary><b>Is this compliant with GDPR's right to erasure?</b></summary>

Crypto-shredding is a widely discussed technique for making data permanently inaccessible. Whether it
satisfies a specific legal obligation depends on your jurisdiction, your data flows and the limits listed
above, so ask your privacy counsel. fincrypt gives you the mechanism and the evidence: `verify-shred`,
erasure certificates and the audit log.

</details>

<details>
<summary><b>How do erasure and record-keeping rules fit together?</b></summary>

Use purposes and legal holds. Put data you may erase on request (marketing, preferences) under its own
purpose, keep data you must retain (KYC, transactions) under the default purpose until its retention
period ends, and place customers under legal hold when a case requires it. `impact` shows the result
before anything is destroyed.

</details>

<details>
<summary><b>Can I still analyze encrypted data?</b></summary>

Yes, within limits. Tokenized customer ids, `deterministic` and `hmac` columns support joins, counts,
`GROUP BY` and deduplication. `fpe` values pass format validators. Aggregates over numeric columns need
those columns left unencrypted or decrypted under an audited role.

</details>

<details>
<summary><b>What about models already trained on a customer's data?</b></summary>

Shredding makes the training data unreadable, so the customer is excluded from any retraining. A model
trained on *decrypted* values may still have memorized them; retrain without the customer, or train on
ciphertext in the first place. [finleak](https://github.com/vasukoduri/finleak) can test a model for
memorized identifiers.

</details>

---

## 🗺️ Roadmap

- Master key providers for Azure Key Vault, Google Cloud KMS and HashiCorp Vault
- Spark and DuckDB UDFs, and SQLAlchemy integration
- Per-customer key rotation (re-encrypting their data under a new key)
- Faster Luhn-preserving FPE
- Postgres keystore backend for multi-writer pipelines
- PDF erasure certificates

---

## 📖 Citation

If you use fincrypt in research, please cite it. GitHub's **Cite this repository** button (from [`CITATION.cff`](CITATION.cff)) gives APA and BibTeX; or use:

```bibtex
@software{koduri_fincrypt_2026,
  author  = {Koduri, Vasu},
  title   = {fincrypt: Field-Level Encryption with Per-Customer Keys and Crypto-Shredding},
  year    = {2026},
  url     = {https://github.com/vasukoduri/fincrypt}
}
```

---

## 🤝 Contributing

Issues and pull requests are welcome. Run `pip install -e ".[dev]"`, then `pytest` and `ruff check`
before opening a pull request.

## 📄 License

Apache 2.0. See [LICENSE](LICENSE).
