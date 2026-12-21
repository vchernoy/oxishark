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
