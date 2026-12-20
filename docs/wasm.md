# oxishark in the browser (WebAssembly)

<<<<<<< HEAD
The `web/` page parses the user's pcap/pcapng in the browser. The file is never uploaded: the page only
requests static files from its own server (`index.html`, `app.js`, `worker.js`, `pkg/*.wasm`), and the CSP in
`index.html` forbids any other connection (`connect-src 'self'`). `tools/wasm/browser.mjs` checks in Chromium
that no other requests are made while parsing.
=======
The `web/` page parses the user's pcap/pcapng in the browser. The file is never sent anywhere:
the page contacts only its own server for static assets (`index.html`, `app.js`, `worker.js`,
`pkg/*.wasm`), and the CSP in `index.html` forbids any other connections (`connect-src 'self'`).
`tools/wasm/browser.mjs` checks in Chromium that parsing makes no other requests.
>>>>>>> origin/main

## Layout

```
<<<<<<< HEAD
crates/oxishark-wasm   cdylib: StreamParser (file chunks in, TSV rows out; ChunkParser + dissect from oxishark-core)
                       and parse_capture(bytes) -> JSON (whole file at once, read_capture)
web/                   index.html, app.js (table, filter, pages), worker.js (reads the file in chunks, StreamParser)
=======
crates/oxishark-wasm   cdylib: parse_capture(bytes) -> JSON (read_capture + dissect + COLUMNS from oxishark-core)
web/                   index.html, app.js (table, filter, pages), worker.js (reads the file, calls Wasm)
>>>>>>> origin/main
web/examples/          three built-in examples: small.pcap, varied.pcap, bad.pcap (in git)
tools/wasm/            build.sh, check.mjs (Node), browser.mjs (Chromium), serve.mjs (static server)
```

<<<<<<< HEAD
- `oxishark-core` has no dependencies and `unsafe_code = "forbid"`: it builds for `wasm32-unknown-unknown`
  as is. Only `oxishark-wasm` depends on `wasm-bindgen`.
- `oxishark-wasm` has the same lints except `unsafe_code = "deny"` instead of `forbid`: the `#[wasm_bindgen]`
  macro expands to `unsafe` glue, and `forbid` cannot be relaxed locally. The crate's own code has no `unsafe`.
- `parse_capture` reply format: `{"ok":true,"columns":[...],"rows":[[...],...],"warning":null|"..."}` or
  `{"ok":false,"error":"..."}`. Columns and cells are the same as in `oxishark table` (repeated fields joined
  with `|`).
- `StreamParser` (what the page uses): `push(chunk) -> String` and `finish() -> String` return TSV rows (cells
  joined with a tab, `\n` after each row, no header) for the frames completed so far. `StreamParser.columns()`
  gives the header; `error()` (not a pcap/pcapng, or an empty file), `warning()` (the file ends early) and
  `frames()` are read after the calls. Header plus rows are byte for byte the output of `oxishark table`.
- `cargo deny`: the transitive `unicode-ident` is licensed `(MIT OR Apache-2.0) AND Unicode-3.0`, so
  `Unicode-3.0` is allowed in `deny.toml` (it is a build-time dependency of the macro; no such code is in the
  `.wasm`).

## Build and check
=======
- `oxishark-core` was not changed and remains dependency-free with `unsafe_code = "forbid"`: it builds for
  `wasm32-unknown-unknown` as is. Only `oxishark-wasm` depends on `wasm-bindgen`.
- `oxishark-wasm` has the same lints, except `unsafe_code = "deny"` instead of `forbid`: the `#[wasm_bindgen]` macro
  generates `unsafe` glue, and `forbid` cannot be relaxed locally. The crate's own code has no `unsafe`.
- Response format: `{"ok":true,"columns":[...],"rows":[[...],...],"warning":null|"..."}` or
  `{"ok":false,"error":"..."}`. Columns and cells are the same as in `oxishark table` (repeated fields joined with `|`).
- `cargo deny`: the transitive `unicode-ident` has the license `(MIT OR Apache-2.0) AND Unicode-3.0`, so
  `Unicode-3.0` was added to `deny.toml` (it is a build-time dependency of the macro; there is no such code in the `.wasm`).

## Building and checking
>>>>>>> origin/main

```
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version =0.2.130 --locked   # same version as the wasm-bindgen crate
make wasm            # tools/wasm/build.sh -> web/pkg/ (not in git)
make wasm-check      # + cargo build --release + node tools/wasm/check.mjs
node tools/wasm/serve.mjs 8080   # http://127.0.0.1:8080/
node tools/wasm/browser.mjs corpus/synthetic/tcp_http.pcap shot.png   # needs playwright
<<<<<<< HEAD
node tools/wasm/browser.mjs --examples shots/   # clicks all three example buttons, a screenshot of each in shots/
node tools/wasm/browser.mjs --all               # every corpus file through the page, first and last page vs the CLI
```

`check.mjs` runs the Wasm in Node on every `corpus/**/*.pcap[ng]` and compares its table with the output of
`oxishark table`, cell for cell, through both entry points: `parse_capture`, and `StreamParser` with chunks of
1, 7, 64 and 4096 bytes and 1 MiB, plus every truncation point of the small files (rows and warning). A file
the CLI rejects must be rejected by the Wasm too. In CI this is the `wasm` job. `browser.mjs --all` opens every
corpus file through the page and compares the first and the last page with the CLI (a file the CLI rejects must
show an error on the page).

## Examples ("try an example")

Three buttons above the table load files from `web/examples/` (a same-origin fetch, the CSP is unchanged) and
hand them to the same Worker as a picked file. The files are in git and ship as part of `web/` (`pages.yml`
publishes the whole directory; `tools/wasm/build.sh` checks that they exist).

| File | Size | Contents | Source |
|---|---|---|---|
| `small.pcap` | 518 B, 5 frames | TCP handshake, HTTP GET and a 200 reply: a good first file | copy of `corpus/synthetic/tcp_http.pcap` (`gen_synthetic.py`) |
| `varied.pcap` | about 1.1 MB, 531 frames | real loopback traffic: HTTP (keep-alive, 404, POST, JSON, large replies), DNS (A, AAAA, NXDOMAIN), UDP (echo, ICMP port unreachable), TCP connection refused and RST, ICMP ping, TLS 1.2/1.3 (`openssl s_server` with a self-signed certificate, curl and `openssl s_client`) | recaptured by `tools/corpus/gen_examples.py` (root, dumpcap, openssl, curl, scapy); only local container traffic and the names example.com / localhost |
| `bad.pcap` | about 22 KB, 182 frames | TCP retransmits, duplicates and reordered segments, frames truncated at various offsets, corrupted headers (IHL, lengths, TCP data offset, IP version, ethertype, a DNS compression loop), random noise | `gen_examples.py bad`, deterministic (scapy, seed 38) |

Regenerate: `python3 tools/corpus/gen_examples.py` (or with one of `small`, `varied`, `bad` after the output
directory). `varied.pcap` is recorded anew every time, so its bytes differ; after recapturing run
`node tools/wasm/browser.mjs --examples`. The examples are not in `corpus/`, so the oracle (`make oracle`) does
not compare them; `browser.mjs` compares the page's table with `oxishark table`.

## Large files

The page does not limit the file size (the former 1 GiB `MAX_BYTES` is gone). The file is never held whole,
neither in JS nor in Wasm memory:

- the worker reads it in 4 MiB slices (`File.slice().arrayBuffer()`) and pushes each slice straight into
  `StreamParser.push`. The same parser (`ChunkParser` in `oxishark-core`) that the CLI uses (`CaptureReader`)
  keeps only the bytes of the unfinished record, and complete frames are dissected as slices of that buffer
  without copying;
- rows come back as one batch per slice and are sent to the main thread with `postMessage`; there is no longer
  one huge JSON or an array of cell arrays: the page keeps one string per frame (cells joined with a tab), about
  250 bytes per frame;
- Wasm memory does not depend on the file size (a 4 MiB slice, one record, the rows of one batch); only the
  tab's memory for the table grows: about 250 MiB per million frames. Measured in headless Chromium (158): a
  1.7 GB file (4 million frames) was parsed in 39 s, with a 1.0 GiB page heap and 1.3 GiB for the whole renderer
  process; 425 MB (1 million frames) took 10 s with a 257 MiB heap. The limit is now the number of frames the
  tab can hold in memory, not the file size (not measured above 4 million frames);
- the table shows pages of 500 rows; the filter (case-insensitive substring) works over all rows.

## Publishing on GitHub Pages

The workflow `.github/workflows/pages.yml` builds `web/` and publishes it with `actions/deploy-pages` (on push
to `main` and manually). **The repository owner must enable Pages once: Settings -> Pages -> Source: GitHub
Actions.** Without it the `deploy` step fails; other checks are unaffected.
=======
node tools/wasm/browser.mjs --examples shots/   # clicks all three example buttons, saves a screenshot of each in shots/
```

`check.mjs` runs Wasm in Node on every `corpus/**/*.pcap[ng]` and compares the table with the output of
`oxishark table` row by row, cell by cell (22 files, 290 frames in the repository; on `corpus/generated`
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

## Large files

`read_capture` takes the whole file as a single slice; there is no streaming parse (related to #9). Therefore:

- the worker reads the file in 32 MiB chunks (`File.slice`), shows progress and assembles a single `Uint8Array`;
- then the bytes are copied into Wasm linear memory, and the result (JSON) is written there too; for
  dense traffic it is several times larger than the file. The Wasm memory limit is 4 GiB;
- so the page refuses up front for files larger than **1 GiB** (`MAX_BYTES` in `web/worker.js`),
  and larger captures need the CLI. The real ceiling depends on the browser and the traffic density;
- the table is shown in pages of 500 rows, and the filter works over all rows held in the tab's memory.

True streaming parsing (in chunks, without the whole file in memory) would require changes in `oxishark-core`
(an iterator over records) and is done together with #9.

## Publishing on GitHub Pages

The workflow `.github/workflows/pages.yml` builds `web/` and deploys it via `actions/deploy-pages`
(on push to `main` and manually). **The repository owner must enable Pages once:
Settings -> Pages -> Source: GitHub Actions.** Without that, the `deploy` step fails; the other checks are unaffected.
>>>>>>> origin/main
