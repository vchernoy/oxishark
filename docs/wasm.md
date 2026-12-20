# oxishark in the browser (WebAssembly)

The `web/` page parses the user's pcap/pcapng in the browser. The file is never sent anywhere:
the page contacts only its own server for static assets (`index.html`, `app.js`, `worker.js`,
`pkg/*.wasm`), and the CSP in `index.html` forbids any other connections (`connect-src 'self'`).
`tools/wasm/browser.mjs` checks in Chromium that parsing makes no other requests.

## Layout

```
crates/oxishark-wasm   cdylib: `Session` (push a capture in chunks, set a display filter, scan, fetch rows) and
                       parse_capture(bytes) -> JSON (whole table at once; used by check.mjs)
web/                   index.html, app.js (virtual table, filter box), worker.js (reads the file, scans with the filter, serves rows)
web/examples/          three built-in examples: small.pcap, varied.pcap, bad.pcap (in git)
tools/wasm/            build.sh, check.mjs (Node), browser.mjs (Chromium), serve.mjs (static server)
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

- **Wasm API** (`crates/oxishark-wasm/src/session.rs`): `Session.streaming()` + `push(chunk)` + `finish()` parse the capture chunk by chunk and keep the frames (their captured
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
- **No database**: every filter walks the frames in memory again; persistence is a separate issue (#34).
- CSP and network: unchanged; the worker, the Wasm and the examples are all same-origin and the browser check asserts that
  there are no other requests.

`tools/wasm/browser.mjs` covers all of this in Chromium: the first rows and the total against `oxishark table`; 11 filters
against `oxishark -Y` on each example (counts and rendered rows); three invalid or unsupported filters; scrolling to the
middle and the end of the table; the DOM row count; column resizing; and a 40x concatenation of `varied.pcap` (21 240 frames,
about 45 MB) where a second filter replaces the first one mid-scan and the result must equal `-Y` of the second filter.

## Large files

The file is never held whole, neither in JS nor in Wasm memory:

- the worker reads it in 4 MiB slices (`File.slice().arrayBuffer()`) and pushes each slice straight into
  `Session.push`. The same parser (`ChunkParser` in `oxishark-core`) that the CLI uses (`CaptureReader`) keeps only the
  bytes of the unfinished record; each complete frame is dissected as a slice of its buffer and then its captured bytes
  are copied once into a segmented arena (segments of 64 MiB, so there is no huge reallocation) with about 32 bytes of
  bookkeeping per frame. Filters and row requests dissect frames from that arena;
- before streaming, the bytes were copied into a `Uint8Array`, then into Wasm memory, and the parsed frames came on top
  (about 2.4 times the file), which is why the page refused files over 1 GiB. Now Wasm memory holds about the file size
  (captured bytes) plus the bookkeeping, so the limit is `MAX_BYTES = 3 GiB` in `web/worker.js` (Wasm linear memory is
  4 GiB). Beyond it the page says so and recommends the CLI, whose memory does not depend on the file size;
- the table is virtual (see above) and the filter scans the frames held in the tab's memory.

Measured in headless Chromium (158) on generated captures: a 425 MB file (1 million frames) opens in 1.2 s and the
renderer process holds 0.85 GiB; a 1.7 GB file (4 million frames, over the former limit) opens in 4.6 s with 2.4 GiB for
the whole renderer process, and a filter scan over all 4 million frames takes 10.7 s. Files between 3 GiB and 4 GiB and
captures made of tiny frames (more bookkeeping per byte) have not been measured.

## Publishing on GitHub Pages

The workflow `.github/workflows/pages.yml` builds `web/` and deploys it via `actions/deploy-pages`
(on push to `main` and manually). **The repository owner must enable Pages once:
Settings -> Pages -> Source: GitHub Actions.** Without that, the `deploy` step fails; the other checks are unaffected.
