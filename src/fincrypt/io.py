"""Read and write CSV, TSV, JSON Lines and Parquet files, whole or in chunks.

Chunked reading and writing keeps memory flat, so files much larger than RAM can be encrypted. CSV and
JSON Lines need nothing extra; Parquet needs ``pip install "fincrypt[parquet]"``.
"""

from __future__ import annotations

import csv
import json
import os
from collections.abc import Iterator
from pathlib import Path

from .errors import FincryptError

DEFAULT_CHUNK = 100_000


def _fmt(path: str | os.PathLike) -> str:
    name = str(path).lower()
    for ext, fmt in (
        (".parquet", "parquet"), (".pq", "parquet"), (".jsonl", "jsonl"), (".ndjson", "jsonl"),
        (".tsv", "tsv"), (".csv", "csv"),
    ):  # fmt: skip
        if name.endswith(ext):
            return fmt
    raise FincryptError(f"can't tell the format of {path}; use .csv, .tsv, .jsonl or .parquet")


def _need_pyarrow() -> None:
    try:
        import pyarrow  # noqa: F401
    except ImportError:
        raise FincryptError('Parquet needs pyarrow: pip install "fincrypt[parquet]"') from None


def check_output(path: str | os.PathLike) -> None:
    """Fail before any work if the output format can't be written."""
    if _fmt(path) == "parquet":
        _need_pyarrow()


def _clean(r: dict) -> dict:
    return {k: (None if v == "" else v) for k, v in r.items()}


def iter_chunks(path: str | os.PathLike, chunk_size: int = DEFAULT_CHUNK) -> Iterator:
    """Yield the file in chunks: PyArrow tables for Parquet, lists of dicts otherwise."""
    fmt = _fmt(path)
    if not Path(path).exists():
        raise FincryptError(f"{path} not found")
    if fmt == "parquet":
        _need_pyarrow()
        import pyarrow as pa
        import pyarrow.parquet as pq

        pf = pq.ParquetFile(path)
        for batch in pf.iter_batches(batch_size=chunk_size):
            yield pa.Table.from_batches([batch])
        return
    if fmt == "jsonl":
        buf = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    buf.append(json.loads(line))
                    if len(buf) >= chunk_size:
                        yield buf
                        buf = []
        if buf:
            yield buf
        return
    with open(path, newline="", encoding="utf-8-sig") as f:
        buf = []
        for r in csv.DictReader(f, delimiter="\t" if fmt == "tsv" else ","):
            buf.append(_clean(r))
            if len(buf) >= chunk_size:
                yield buf
                buf = []
        if buf:
            yield buf


def read_table(path: str | os.PathLike):
    """The whole file: a PyArrow table for Parquet, a list of dicts otherwise."""
    fmt = _fmt(path)
    if fmt == "parquet":
        _need_pyarrow()
        import pyarrow.parquet as pq

        if not Path(path).exists():
            raise FincryptError(f"{path} not found")
        return pq.read_table(path)
    out: list = []
    for chunk in iter_chunks(path, chunk_size=1 << 62):
        out.extend(chunk)
    return out


class ChunkWriter:
    """Writes chunks to one output file; the first chunk fixes the columns (and the Parquet schema)."""

    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.fmt = _fmt(path)
        if self.fmt == "parquet":
            _need_pyarrow()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._f = None
        self._w = None
        self._schema = None
        self.rows = 0

    def write(self, chunk) -> None:
        if self.fmt == "parquet":
            self._write_parquet(chunk)
            return
        rows = chunk.to_pylist() if type(chunk).__name__ == "Table" else chunk
        if self._f is None:
            self._f = open(self.path, "w", newline="", encoding="utf-8")
            if self.fmt != "jsonl":
                names: dict[str, None] = {}
                for r in rows:
                    names.update(dict.fromkeys(r))
                self._w = csv.DictWriter(
                    self._f, fieldnames=list(names), delimiter="\t" if self.fmt == "tsv" else ",", restval=""
                )
                self._w.writeheader()
        for r in rows:
            if self.fmt == "jsonl":
                self._f.write(json.dumps(r, default=str) + "\n")
            else:
                self._w.writerow({k: ("" if v is None else v) for k, v in r.items()})
        self.rows += len(rows)

    def _write_parquet(self, chunk) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        table = chunk if type(chunk).__name__ == "Table" else pa.Table.from_pylist(chunk)
        if self._w is None:
            # an all-empty column in the first chunk would fix its type to null: use string instead
            fields = [pa.field(f.name, pa.string()) if pa.types.is_null(f.type) else f for f in table.schema]
            self._schema = pa.schema(fields)
            self._w = pq.ParquetWriter(self.path, self._schema)
        try:
            table = table.select(self._schema.names).cast(self._schema)
        except (pa.ArrowInvalid, pa.ArrowNotImplementedError, KeyError) as e:
            raise FincryptError(
                f"rows after {self.rows:,} don't match the first chunk's column types ({e}); "
                "use --chunk-size 0 to process the file in one piece"
            ) from None
        self._w.write_table(table)
        self.rows += table.num_rows

    def close(self) -> None:
        if self.fmt == "parquet":
            if self._w is not None:
                self._w.close()
            else:  # no rows at all: still write a valid empty file
                import pyarrow as pa
                import pyarrow.parquet as pq

                pq.write_table(pa.table({}), self.path)
        elif self._f is not None:
            self._f.close()
        else:
            self.path.write_text("")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def write_table(data, path: str | os.PathLike) -> None:
    with ChunkWriter(path) as w:
        w.write(data)
