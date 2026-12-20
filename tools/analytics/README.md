# Streaming selected columns from Python

For a plain file, the CLI alone is the smallest option. From the repository
root, build with `cargo build --release` and put `target/release` on PATH.

```sh
OXISHARK_COMPAT=4.6.10 oxishark -n -r web/examples/varied.pcap -T fields \
  -E separator=, -E quote=d -e frame.number -e ip.src > packets.csv
```

For incremental analysis, run Python 3.10+ with `PYTHONPATH=tools/analytics`.
The adapter starts one CLI child. Only the exporter and its tests need PyArrow.

```python
from columns import batches

with batches("web/examples/varied.pcap", ["frame.number", "ip.src"]) as source:
    for columns in source:
        print(len(columns["frame.number"]))
```

Consume to exhaustion to check the child exit status. Breaking early stops
the child. Select distinct names from `oxishark --list-output-fields`. The
adapter uses the 4.6.10 profile, decodes doubled quotes and backslashes, and
returns text. Absent and empty values both become empty strings. Repeated
values stay joined. Python's CSV field size limit applies. Treat all capture
text as untrusted, especially when opening CSV in spreadsheets.

```sh
# In a virtual environment
python3 -m pip install pyarrow
python3 tools/analytics/test_columns.py
python3 tools/analytics/export.py web/examples/varied.pcap packets.parquet \
  -e frame.number -e ip.src --size 8192
```

Use `-` for stdin or `.arrow` for an Arrow IPC stream (read with
`pyarrow.ipc.open_stream`). Use a new destination. Memory depends on batch
size, field widths and writer buffers. Parquet also keeps row-group metadata
until close. This prototype leaves the native bindings decision open.

## Comparison on Linux

With PyArrow 26.0.1, pipe the global header of `web/examples/varied.pcap`
once and its records (bytes from offset 24) 200 or 2000 times into each
command. Use the five fields in `test_columns.py`, 8192 rows per batch and
GNU time `%M` on the consumer (maximum process RSS, excluding the producer,
not a sum across processes). The release CLI included the tunnel decoder
from #162. All decoded rows matched across the three files in order.

| Input bytes | Frames | CSV KiB | IPC KiB | Parquet KiB |
|---:|---:|---:|---:|---:|
| 225210024 | 106200 | 1532 | 132652 | 141856 |
| 2252100024 | 1062000 | 1512 | 131784 | 141836 |

These measurements cover one repeated fixture. CSV is a good default for
simple extraction. Choose the optional writer for columnar consumers.
