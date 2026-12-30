"""Export field columns as Arrow IPC streams or Parquet."""

import argparse
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
from columns import arrow_schema, batches, record_batches


def export(capture, fields, destination, *, arrow_reader=False, types=None, **options):
    writer = {".arrow": pa.ipc.new_stream, ".parquet": pq.ParquetWriter}
    if destination.suffix not in writer:
        raise ValueError("choose .arrow or .parquet")
    if types and not arrow_reader:
        raise ValueError("typed columns require --arrow-reader")
    schema = arrow_schema(fields, types)
    source_context = (
        record_batches(capture, fields, types=types, **options)
        if arrow_reader
        else batches(capture, fields, **options)
    )
    with destination.open("xb") as output:
        try:
            with (
                source_context as source,
                writer[destination.suffix](output, schema) as sink,
            ):
                for columns in source:
                    sink.write_batch(
                        columns if arrow_reader else pa.record_batch(columns, schema=schema)
                    )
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
    parser.add_argument(
        "--arrow-reader", action="store_true", help="use the optional Arrow TSV reader"
    )
    parser.add_argument(
        "--type", dest="column_types", metavar="FIELD=TYPE", action="append", default=[]
    )
    args = vars(parser.parse_args())
    types = {}
    for item in args.pop("column_types"):
        name, separator, dtype = item.partition("=")
        if not separator or not name or not dtype or name in types:
            parser.error("--type requires distinct FIELD=TYPE assignments")
        types[name] = dtype
    export(**args, types=types)


if __name__ == "__main__":
    main()
