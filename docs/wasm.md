# oxishark in the browser (WebAssembly)

The `web/` page parses the user's pcap/pcapng in the browser. The file is never sent anywhere:
the page contacts only its own server for static assets (`index.html`, `app.js`, `worker.js`,
`pkg/*.wasm`), and the CSP in `index.html` forbids any other connections (`connect-src 'self'`).
`tools/wasm/browser.mjs` checks in Chromium that parsing makes no other requests.

## Layout

```
crates/oxishark-wasm   cdylib: `Session` (push a capture in chunks, set a display filter, scan, fetch rows) and
                       parse_capture(bytes) -> JSON (whole table at once; used by check.mjs)
web/                   index.html, app.js (virtual table, filter box), worker.js (reads the file, spools it to OPFS, scans with the filter, serves rows)
web/examples/          three built-in examples: small.pcap, varied.pcap, bad.pcap (in git)
tools/wasm/            build.sh, check.mjs (Node), browser.mjs (Chromium), measure.mjs (sizes and timings), serve.mjs (static server), stamp.py (deploy)
```

- `oxishark-core` was not changed and remains dependency-free with `unsafe_code = "forbid"`: it builds for
  `wasm32-unknown-unknown` as is. Only `oxishark-wasm` depends on `wasm-bindgen`.
- `oxishark-wasm` has the same lints, except `unsafe_code = "deny"` instead of `forbid`: the `#[wasm_bindgen]` macro
  generates `unsafe` glue, and `forbid` cannot be relaxed locally. The crate's own code has no `unsafe`.
- Response format: `{"ok":true,"columns":[...],"rows":[[...],...],"warning":null|"..."}` or
  `{"ok":false,"error":"..."}`. Columns and cells are the same as in `oxishark table` (repeated fields joined with `|`).
- `cargo deny`: the transitive `unicode-ident` has the license `(MIT OR Apache-2.0) AND Unicode-3.0`, so
  `Unicode-3.0` was added to `deny.toml` (it is a build-time dependency of the macro; there is no such code in the `.wasm`).

## Building and checking

```
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version =0.2.130 --locked   # same version as the wasm-bindgen crate
make wasm            # tools/wasm/build.sh -> web/pkg/ (not in git)
make wasm-check      # + cargo build --release + node tools/wasm/check.mjs
node tools/wasm/serve.mjs 8080   # http://127.0.0.1:8080/
node tools/wasm/browser.mjs corpus/synthetic/tcp_http.pcap shot.png   # needs playwright
node tools/wasm/browser.mjs --examples shots/   # clicks all three example buttons, saves a screenshot of each in shots/
```

`check.mjs` runs Wasm in Node on every `corpus/**/*.pcap[ng]` and compares the table with the output of
`oxishark table` row by row, cell by cell, through `parse_capture` and through `Session.streaming()` with chunks of
1, 7, 64 and 4096 bytes and 1 MiB (plus every truncation point of the small files, rows and warning) (22 files, 290 frames in the repository; on `corpus/generated`
another 7984 frames: 0 differences). A file the CLI rejects must also be rejected by Wasm. In CI this is the `wasm` job.

## Examples ("try it with an example")

The three buttons above the table load files from `web/examples/` (a fetch to the same origin, the CSP is unchanged)
and pass them to the same Worker as a file the user picks. The files are in git and are part of the build as part of
`web/` (`pages.yml` publishes the whole directory; `tools/wasm/build.sh` checks that they are present).

| File | Size | Contents | Source |
|---|---|---|---|
| `small.pcap` | 518 B, 5 frames | TCP handshake, HTTP GET and a 200 response: a convenient place to start | copy of `corpus/synthetic/tcp_http.pcap` (`gen_synthetic.py`) |
| `varied.pcap` | about 1.1 MB, 531 frames | real loopback traffic: HTTP (keep-alive, 404, POST, JSON, large responses), DNS (A, AAAA, NXDOMAIN), UDP (echo, ICMP port unreachable), TCP: connection refused and RST, ICMP ping, TLS 1.2/1.3 (`openssl s_server` with a self-signed certificate, curl and `openssl s_client`) | recaptured by `tools/corpus/gen_examples.py` (root, dumpcap, openssl, curl, scapy); only the container's local traffic and the names example.com / localhost |
| `bad.pcap` | about 22 KB, 182 frames | TCP retransmissions, duplicates and reordering of segments, frames truncated at various offsets, corrupted headers (IHL, lengths, TCP data offset, IP version, ethertype, a circular reference in DNS), random garbage | `gen_examples.py bad`, deterministic (scapy, seed 38) |

Regenerating: `python3 tools/corpus/gen_examples.py` (or with one of the names `small`, `varied`, `bad` after
the output directory). `varied.pcap` is rewritten from scratch each time, so its bytes differ; after
recapturing, run `node tools/wasm/browser.mjs --examples`. The examples are not in `corpus/`, and the oracle
(`make oracle`) does not compare them; `browser.mjs` checks the page's table against `oxishark table`.

## Display filters, virtual table, incremental scan

The filter box takes the Wireshark display filter language implemented by `crates/oxishark-filter` (the same engine
as `oxishark -Y`; currently its reference evaluator, so the page and the CLI agree by construction).

- **Wasm API** (`crates/oxishark-wasm/src/session.rs`): `Session.streaming()` (or `Session.spooled()`, see below) + `push(chunk)` + `finish()` parse the capture chunk by chunk and keep the frames (their captured
  bytes, not the file) in Wasm memory (`new Session(bytes)` does the same for a whole buffer); `info()` gives the columns and the frame count; `set_filter(text)` returns `{"ok":true}` or
  `{"ok":false,"kind","offset","message"}` (kind `unsupported` is valid syntax that is not implemented yet; after an error
  the previous filter stays active); `scan(start, count)` returns the indices of the frames in that range that pass;
  `rows(indices)` returns the table rows (JSON) for just those frames. The page never receives the whole table.
- **Incremental scan** (`web/worker.js`): a filter walks the frames in steps of about 25 ms (the step size adapts), posts
  the hits of each step (`processed / total, found` is shown next to a progress bar) and yields to the message queue between
  steps. Typing a new filter makes the running scan stop at the next step and starts a new one; a blank filter shows all
  frames without scanning. Row requests are served between steps, so the table stays usable during a scan.
- **Invalid filters**: the message (with the reason from the parser) appears under the input, the input is marked
  `aria-invalid`, and the table keeps showing the last valid filter.
- **Virtual table** (`web/app.js`): only the rows in view plus a small overscan are in the DOM (about 40 `div` rows, not one
  per frame); a spacer of `rows x 20 px` provides the scrollbar. Rows are fetched from the worker on demand and cached
  (up to 4000). Above 500 000 rows the spacer would exceed browser element-height limits, so the scroll position is mapped
  proportionally to the row number (the wheel then jumps more than one row per notch; the scrollbar still reaches every row).
  Columns are resized by dragging the right edge of a header cell.
- **No database**: every filter walks all the frames again (from memory or from the OPFS spool, see "Browser storage"); there is no query index beyond the per-frame offsets.
- CSP and network: unchanged; the worker, the Wasm and the examples are all same-origin and the browser check asserts that
  there are no other requests.

`tools/wasm/browser.mjs` covers all of this in Chromium: the first rows and the total against `oxishark table`; 11 filters
against `oxishark -Y` on each example (counts and rendered rows); three invalid or unsupported filters; scrolling to the
middle and the end of the table; the DOM row count; column resizing; and a 40x concatenation of `varied.pcap` (21 240 frames,
about 45 MB) where a second filter replaces the first one mid-scan and the result must equal `-Y` of the second filter.

## Large files and browser storage (OPFS)

The file is never held whole, neither in JS nor in Wasm memory. The worker reads it in 4 MiB slices
(`File.slice().arrayBuffer()`) and pushes each slice into `Session.push`; the same parser (`ChunkParser` in
`oxishark-core`) that the CLI uses keeps only the bytes of the unfinished record. What happens to the captured bytes of
each complete frame depends on the storage mode, which the page shows under the filter box:

| | `opfs` (preferred) | `memory` (fallback) |
|---|---|---|
| Wasm API | `Session.spooled()` | `Session.streaming()` |
| frame bytes | spooled to a file in the Origin Private File System | copied once into 64 MiB arena segments in Wasm memory |
| Wasm memory | the index only: one 48-byte `Meta` per frame (number, timestamp, original length, link type, offset, length, conversation note), plus 96 bytes of conversation fields for each TCP frame | the index plus the bytes of all frames |
| scan / rows | the worker reads the bytes back from OPFS and hands them to Wasm, which dissects them again | dissect straight from the arena |
| limit | storage quota, and 8 388 608 frames (`MAX_FRAMES`) | 3 GiB (`MAX_BYTES`, Wasm linear memory is 4 GiB) |

**Spooling.** After each `push` the worker calls `Session.take_spool()` (the captured bytes of the frames parsed by
that push, link-layer data only, no pcap headers) and writes them to the spool file through a synchronous access handle
(`createSyncAccessHandle`, available in workers) at the next offset. The `Meta.off` of every frame is its offset in
that stream, so frames are contiguous and in order. The file is `oxishark-spool/capture-<uuid>.spool` in the page's
private OPFS; it is only readable by this origin and nothing is uploaded.

**Index.** `Meta` has 48 bytes per frame (it was 40 before the conversation fields of #31; 41.9 measured then, with the
growth slack of the vector). It has no protocol summary: the table cells are produced by dissecting the frame again,
exactly as in memory mode, so rows and filters are identical in both modes by construction (`browser.mjs` runs the same comparisons with `-Y` in both).
The fields that depend on the conversation (`tcp.stream`, relative `tcp.seq`/`tcp.ack`, `tcp.analysis.*`) cannot be
worked out by dissecting one frame again: the history of the whole flow is needed. They are computed once, as the frames
arrive (the same conversation table as the CLI, bounded the same way), and kept as an `Annotation` of 96 bytes for each
TCP frame (`Store::notes`, an index from `Meta`); dissecting the frame again applies it. The frame that completes an HTTP message (TCP reassembly) also keeps the
`tcp.reassembled.*` / `tcp.segment*` values and the message's `http.*` values in a box, so those frames cost more; the
frames before it keep a flag that hides their `http.*` fields. A capture of only TCP frames
so costs 144 bytes per frame in Wasm memory, which is why `MAX_FRAMES` is now 8 388 608 (1.2 GB at most; the
limit was 16 777 216 when the index was 40 bytes per frame).
A filter is therefore still a full pass over the capture (re-dissecting every frame), not a lookup in the index; the
index only makes that pass possible without the frame bytes in memory.

**Reading back.** A scan step asks `Session.plan(start, count, 16 MiB)` for the byte range of the next run of frames
(contiguous, so one read), reads it from OPFS into a reused buffer and calls `Session.scan_bytes`. Steps stay about 25 ms,
the scan is cancelled between steps exactly as in memory mode. Rows for the table are fetched with
`Session.locate(indices)` (one read per visible row) and `Session.rows_bytes`.

**Cleanup.** The spool file is removed (1) when the "close and delete stored data" button is pressed, (2) when another
capture is opened (the page asks the old worker to delete its file, waits up to 1.5 s, then terminates it; a new worker
also deletes every unlocked file in the directory before creating its own), and (3) on every page load for files left by
a closed tab or a crash. A file that another tab still holds open is locked by the browser (it cannot be deleted), so
a second tab never removes the first one's capture. A tab killed without a clean close leaves its file until the
next page load or open in any tab.

**Fallback.** The memory mode is used, with the reason printed in the page, when `navigator.storage.getDirectory` or
`createSyncAccessHandle` is missing (a `file://` page has an opaque origin and no OPFS: that is the standalone-file case
of issue #62; some private modes and older Safari), when `navigator.storage.estimate()` says there is less free quota than
the file's size, or when a write fails with a quota error midway (the worker then parses again without OPFS). In
memory mode a file over `MAX_BYTES` is refused with a message that names the storage problem and recommends the CLI.
No fallback changes the CSP or adds a request: OPFS is local storage and the page still issues only same-origin GETs.

**Private windows.** A private (incognito) window reports a large quota, but Chromium caps what a page may write there:
in headless Chromium's non-persistent context the first write past about 1 GiB fails with `QuotaExceededError`. The
fallback handles it (a capture under 3 GiB falls back to memory mode; a larger one is refused with that explanation).

**Not done: reopening without uploading.** Issue #34 also asks to keep the capture across visits. This build
deliberately deletes everything on page load and on the next open (stale files must not pile up in the user's
storage), so a revisit still needs the file again. Persisting it needs a stable file name, an index file with a format
version and the oxishark version (the dissection can change between versions), an expiry and a visible list of stored
captures; that is a separate piece of work.

### Measured (headless Chromium 1243, 4 cores shared with other jobs, so timings vary by about 1.5x between runs)

Captures from `tools/bench/gen.py` (mixed TCP/UDP/ICMP/ARP/IPv6, about 425 bytes per frame), `node tools/wasm/measure.mjs
file.pcap [--memory]` with a persistent browser profile (the default non-persistent context caps OPFS at about 1 GiB):

| Frames | File | Mode | Open = time to first rows | Index in Wasm | Peak memory of all browser processes | Scan `tcp.port == 443` |
|---|---|---|---|---|---|---|
| 1 M | 0.40 GiB | opfs | 1.8 - 2.9 s (3.7 s, 8 s on a cold disk) | 40 MiB | 0.83 - 1.01 GiB | 5.3 - 6.3 s |
| 1 M | 0.40 GiB | memory | 2.0 - 3.0 s | 40 MiB | 1.34 - 1.39 GiB | 4.8 - 5.6 s |
| 4 M | 1.59 GiB | opfs | 11.5 s | 160 MiB | 1.03 GiB | 28.8 s (machine busy) |
| 4 M | 1.59 GiB | memory | 18.8 s (same busy machine) | 160 MiB | 2.80 GiB | 24.8 s |
| 8 M | 3.17 GiB | opfs | 17.4 s | 320 MiB | 1.36 GiB | 43.5 s |
| 8 M | 3.17 GiB | memory | refused: over `MAX_BYTES` | | | |

Rows at the end of a 4 M or 8 M table (random access into the spool): 63 - 127 ms. In OPFS mode the whole browser
(page, worker, Wasm, GPU) stays near 1 GiB however large the capture, instead of growing with it; the cost is the
write to disk while parsing (about 1.2x to 2.3x the memory-mode open time here; raw `createSyncAccessHandle` writes
reached 150 - 190 MB/s in this container) and the same dissection cost per scan as before (the extra read is a
sequential read of the spool, which the OS caches). The 3 GiB file is the largest measured; the `MAX_BYTES` limit is
gone in OPFS mode because memory no longer depends on the file size. The remaining limits are the browser's storage quota
and `MAX_FRAMES = 8 388 608` (index and conversation fields at most 1.2 GB, within the 4 GiB of Wasm memory with room for
the vectors' growth copies); the measurements here were made at 41.9 bytes of index per frame at 1, 4 and 8 M, before the
conversation fields were added (48 bytes, and 96 more for a TCP frame; not re-measured in a browser).

`tools/wasm/browser.mjs` additionally checks (in Chromium): the mode is `opfs` for every example, one spool file whose
size is at most the capture's, the index at most 80 bytes per frame, filters and rows over spooled data against
`oxishark -Y`, the stale-file purge on page load, a second tab's file left alone, the file replaced on reopen and deleted
by the close button, both memory fallbacks (no `getDirectory`; `QuotaExceededError` from `write`) with the same filter
results, and a copy of `web/` stamped by `tools/wasm/stamp.py` (the deployment's `?v=<commit>` URLs) loading and spooling.

## Publishing on GitHub Pages

The workflow `.github/workflows/pages.yml` builds `web/` and deploys it via `actions/deploy-pages`
(on push to `main` and manually). **The repository owner must enable Pages once:
Settings -> Pages -> Source: GitHub Actions.** Without that, the `deploy` step fails; the other checks are unaffected.
