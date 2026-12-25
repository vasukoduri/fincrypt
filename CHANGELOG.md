# Changelog

## 0.1.0

First release.

- **Per-customer keys and crypto-shredding.** Each subject gets a random data key, wrapped under a master key in a SQLite keystore. `shred` deletes the key with SQLite secure delete and `VACUUM`, records a tombstone, and never creates a key for that subject again. `verify-shred` proves a file's rows for those subjects can't be decrypted.
- **Four encryption modes:** `randomized` (AES-256-GCM), `deterministic` (AES-SIV), `fpe` (NIST SP 800-38G FF1, with `keep_first`, `keep_last` and Luhn-preserving cycle walking) and `hmac` (one-way tokens). Every ciphertext is bound to its column; types are preserved.
- **YAML policy** with subject modes (`tokenize`, `encrypt`, `keep`), column scopes (`subject`, `global`) and handling of malformed values, shredded subjects and missing subject ids.
- **Role-based decryption views:** `full`, `hide`, `mask`, `last4`, `ciphertext`.
- **Master-key rotation** that re-wraps every key without touching data files.
- **Shred log export and re-apply** for keystore backup restores.
- **Hash-chained audit log** of decrypts, shreds and rotations, with `verify-audit`.
- **pandas, polars, PyArrow**, lists of dicts and dicts of lists; CSV, TSV, JSON Lines and Parquet files from the CLI.
- **Safe reruns:** every encrypted row carries a `_fincrypt` marker, so already-encrypted values are skipped and a column added to the policy later is encrypted on its own.
- **Legal holds** (`hold`, `release`, `holds`): held subjects are skipped by shredding and retention expiry; releasing a hold applies any postponed expiry.
- **Signed erasure certificates** (`shred --verify ... --certificate`, `verify-certificate`), with verification results and the columns shredding doesn't cover.
- **Purpose-based erasure:** a `purpose` per column gives each subject a key per purpose, so `shred --purpose marketing` erases marketing data and keeps the rest.
- **Retention expiry:** with a `retention` section, keys are per month or year and `expire` destroys keys older than the retention period for every subject not on hold.
- **Dry run** (`impact`): rows, keys and columns a shred would affect, without changing anything.
- **Files larger than memory:** chunked CSV, JSON Lines and Parquet processing (`--chunk-size`), with one audit entry per file.
- **Kafka serializers** (`fincrypt.kafka`) for confluent-kafka and kafka-python, with batched audit entries and token message keys.
- **Test-data masking** (`mask`): realistic, consistent, irreversible copies.
- **AWS KMS master keys** (`init --kms-key-id`, `pip install "fincrypt[aws]"`): the key file holds only KMS-encrypted keys.
- **Data residency:** a `residency` section routes each customer's keys to their region's keystore.
- **CLI:** `init`, `encrypt`, `decrypt`, `impact`, `shred`, `verify-shred`, `verify-certificate`, `hold`, `release`, `holds`, `expire`, `mask`, `rotate-master`, `tombstones`, `verify-audit`, `status`, `demo`.
