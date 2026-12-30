# Streaming selected columns from Python

For a plain file, the CLI alone is the smallest option. From the repository
root, build with `cargo build --release` and put `target/release` on PATH.

```sh
OXISHARK_COMPAT=4.6.10 oxishark -n -r web/examples/varied.pcap -T fields \
  -E separator=, -E quote=d -e frame.number -e ip.src > packets.csv
```

For incremental analysis, run Python 3.10+ with `PYTHONPATH=tools/analytics`.
The adapter starts one CLI child. The plain reader has no PyArrow dependency;
only the optional Arrow reader, exporter and tests need it.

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

## Optional vectorized Arrow reader

The default reader/export remains the strict Python CSV path. For known output
from the CLI, the opt-in Arrow TSV reader converts batches without constructing
a Python object per cell:

```python
from columns import record_batches

with record_batches(
    "web/examples/varied.pcap",
    ["frame.number", "udp.srcport", "dns.qry.name"],
    types={"frame.number": "uint64", "udp.srcport": "uint16"},
) as source:
    for batch in source:
        print(batch.schema, batch.num_rows)
```

Or use the exporter:

```sh
python3 tools/analytics/export.py web/examples/varied.pcap typed.parquet \
  -e frame.number -e udp.srcport -e dns.qry.name --arrow-reader \
  --type frame.number=uint64 --type udp.srcport=uint16
```

Names without an explicit type stay strings; there is no type inference.
Supported explicit types are strings, signed/unsigned integers, floating
point and booleans. Empty scalar cells become null; text cells still
use empty strings. Repeated values are joined as before and cannot be
silently converted to a scalar: invalid or out-of-range conversions fail.
The reader consumes 1 MiB CSV blocks and yields at most `--size` rows
per batch, with possible smaller batches at block boundaries. Exceptionally
wide rows may exceed Arrow's CSV block parser limits; use the strict Python
reader if appropriate for the data and its own CSV field limit. The Arrow
reader is for the CLI's emitted quoting, not an arbitrary strict CSV validator.
Both paths check the child's exit status when consumed to EOF, terminate
the child on early exit, and the exporter removes a new incomplete output
on failure. It never overwrites an existing file.

### Bounded local checkpoint

Linux x86-64, Python 3.12 / PyArrow 25.0.1, checksum-verified native 0.2.0
source-build artifact `f3531980000c` (native sources identical to the
parent `aa0a3f895b34`). Repeat the committed varied.pcap records 1,000
times after one global header (1,126,050,024 bytes; 531,000 frames;
SHA-256 `80c896d8d2996c4791068815aa2da15c29e191a5e25e1781ebf2ddaa09f09f48`).
Export frame.number, ip.src, ip.dst, udp.srcport, dns.qry.name using 8,192
rows per batch to Parquet. Three interleaved runs each on the same input;
wall time starts just before export and ends after close, excludes input
generation and verification. Peak RSS is for the Python process (median
of individual process peaks), native child peak recorded separately.

| Path | Median seconds | Median peak Python RSS (MiB) | Max child RSS (MiB) |
|---|---:|---:|---:|
| Before, Python reader | 1.302 | 106.8 | 40.4 |
| After, default Python reader | 1.163 | 106.8 | 40.5 |
| After, optional Arrow reader | 0.682 | 106.8 | 40.5 |

All three runs preserved all 531,000 rows across the readers; default
Parquet files were byte-identical before/after. In addition, all 103
committed synthetic/example PCAP and PCAPNG fixtures (7,925 rows) matched
for seven text fields and one single-field DNS projection; both default
IPC and Parquet files were byte-identical before/after, and both Arrow
reader file formats had the same decoded rows. Wall times and process RSS
are workload/host-specific; no cross-platform or reference speed claim,
nor a substitute for the pre-merge instruction/allocation comparison.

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
