"""Stream selected CLI columns in Python or export Arrow IPC streams and Parquet."""

import csv
import io
import os
import subprocess
from contextlib import contextmanager
from itertools import islice


def command(cli, capture, fields):
    if not fields or len(set(fields)) != len(fields):
        raise ValueError("select one or more distinct fields")
    return [
        cli,
        "-r",
        capture,
        "-n",
        "-T",
        "fields",
        "-E",
        "quote=d",
        *[a for field in fields for a in ("-e", field)],
    ]


def read_batches(stream, fields, size):
    rows = csv.reader(stream, delimiter="\t", strict=True)
    # A bare newline denotes one absent field. csv.reader returns [] for it.
    if len(fields) == 1:
        rows = (row or [""] for row in rows)
    while batch := list(islice(rows, size)):
        columns = zip(*batch, strict=True)
        yield {
            name: [value.replace("\\\\", "\\") for value in values]
            for name, values in zip(fields, columns, strict=True)
        }


@contextmanager
def batches(capture, fields, *, size=8192, cli="oxishark"):
    """Consume inside a with block. Exiting early stops the child process."""
    if size <= 0:
        raise ValueError("batch size must be positive")
    args = command(cli, capture, fields)
    with subprocess.Popen(
        args, stdout=subprocess.PIPE, env=dict(os.environ, OXISHARK_COMPAT="4.6.10")
    ) as child:
        try:
            yield checked_batches(child, fields, size)
        finally:
            if child.poll() is None:
                child.terminate()


def checked_batches(child, fields, size):

    with io.TextIOWrapper(child.stdout, encoding="utf-8", newline="") as stream:
        yield from read_batches(stream, fields, size)
    if code := child.wait():
        raise subprocess.CalledProcessError(code, child.args)


def arrow_schema(fields, types=None):
    """Select text columns by default; no inference from the first CSV block."""
    import pyarrow as pa  # noqa: PLC0415 -- optional dependency

    if not fields or len(set(fields)) != len(fields):
        raise ValueError("select one or more distinct fields")
    types = {} if types is None else types
    if set(types) - set(fields):
        raise ValueError("types must name selected fields")
    columns = []
    for name in fields:
        dtype = types.get(name, pa.string())
        if isinstance(dtype, str):
            dtype = pa.type_for_alias(dtype)
        if not (
            pa.types.is_string(dtype)
            or pa.types.is_integer(dtype)
            or pa.types.is_floating(dtype)
            or pa.types.is_boolean(dtype)
        ):
            raise ValueError(f"unsupported scalar column type for {name}: {dtype}")
        columns.append((name, dtype))
    return pa.schema(columns)


def read_record_batches(stream, schema, size, *, stop=None):
    """Read the CLI's quoted TSV as Arrow batches, bounded by bytes and rows.

    This is for output from the CLI, not a general-purpose strict CSV validator.
    A BufferedReader is needed to distinguish an empty stream from a blank row.
    """
    import pyarrow as pa  # noqa: PLC0415 -- optional dependency
    import pyarrow.compute as pc  # noqa: PLC0415 -- optional dependency
    import pyarrow.csv as ac  # noqa: PLC0415 -- optional dependency

    if size <= 0:
        raise ValueError("batch size must be positive")
    if not stream.peek(1):
        return
    with ac.open_csv(
        stream,
        read_options=ac.ReadOptions(
            column_names=schema.names, block_size=1024 * 1024, use_threads=False
        ),
        parse_options=ac.ParseOptions(
            delimiter="\t", double_quote=True, newlines_in_values=True, ignore_empty_lines=False
        ),
        convert_options=ac.ConvertOptions(
            column_types={name: pa.string() for name in schema.names}, strings_can_be_null=False
        ),
    ) as reader:
        try:
            for batch in reader:
                for offset in range(0, batch.num_rows, size):
                    sliced = batch.slice(offset, size)
                    arrays = []
                    for field, column in zip(schema, sliced.columns, strict=True):
                        # The CLI doubles backslashes even inside quoted cells.
                        value = pc.replace_substring(column, pattern="\\\\", replacement="\\")
                        if not pa.types.is_string(field.type):
                            # Absent/empty is still "" for text; explicitly typed
                            # scalar columns use null. Repeated fields stay joined;
                            # an incompatible scalar fails rather than being split.
                            value = pc.if_else(pc.equal(value, ""), None, value)
                            value = pc.cast(value, field.type, safe=True)
                        arrays.append(value)
                    yield pa.RecordBatch.from_arrays(arrays, schema=schema)
        except BaseException:
            if stop is not None:
                stop()
            raise


@contextmanager
def record_batches(capture, fields, *, size=8192, cli="oxishark", types=None):
    """Optional vectorized reader. Consume to exhaustion to check child status."""
    if size <= 0:
        raise ValueError("batch size must be positive")
    schema = arrow_schema(fields, types)
    args = command(cli, capture, fields)
    with subprocess.Popen(
        args, stdout=subprocess.PIPE, env=dict(os.environ, OXISHARK_COMPAT="4.6.10")
    ) as child:
        source = checked_record_batches(child, schema, size)
        try:
            yield source
        finally:
            # The reader can have an in-flight pipe read. Stop the producer
            # before closing the reader so an early exit cannot wait for EOF.
            try:
                if child.poll() is None:
                    child.terminate()
            finally:
                source.close()


def checked_record_batches(child, schema, size):
    def stop():
        if child.poll() is None:
            child.terminate()

    yield from read_record_batches(child.stdout, schema, size, stop=stop)
    if code := child.wait():
        raise subprocess.CalledProcessError(code, child.args)
