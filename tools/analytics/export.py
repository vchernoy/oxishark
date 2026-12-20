"""Export field columns as Arrow IPC streams or Parquet."""

import argparse
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
from columns import batches


def export(capture, fields, destination, **options):
    writer = {".arrow": pa.ipc.new_stream, ".parquet": pq.ParquetWriter}
    if destination.suffix not in writer:
        raise ValueError("choose .arrow or .parquet")
    schema = pa.schema([(name, pa.string()) for name in fields])
    with destination.open("xb") as output:
        try:
            with (
                batches(capture, fields, **options) as source,
                writer[destination.suffix](output, schema) as sink,
            ):
                for columns in source:
                    sink.write_batch(pa.record_batch(columns, schema=schema))
        except BaseException:
            destination.unlink(missing_ok=True)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture")
    parser.add_argument("destination", type=Path)
    parser.add_argument("-e", dest="fields", action="append", required=True)
    parser.add_argument("--cli", default="oxishark")
    parser.add_argument("--size", type=int, default=8192)
    export(**vars(parser.parse_args()))


if __name__ == "__main__":
    main()
