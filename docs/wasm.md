# oxishark in the browser (WebAssembly)

[Try DNS errors](https://oxishark.org/?exercise=nxdomain) with the built-in sample.
Choose **Start DNS errors**, then **Apply · NXDOMAIN replies**. You should see frames
4, 8 and 16. Open **Explain the answer** for the matching CLI command.
The [DNS investigation guide](guide-nxdomain.md) shows how to trace one alert back to
all six query and reply frames. In the standalone HTML, choose **Guided exercises → DNS errors**.

## Choose an input

Drop files or choose **Open files** on the start screen or under **Open / Samples**.
The browser checks a bounded prefix of each file to choose the reader from its contents,
not the filename. It then validates the selection with that reader. Choose one PCAP/PCAPNG
capture (uncompressed or gzip, LZ4 or Zstandard), one uncompressed Suricata EVE JSON Lines
file, or 1–16 uncompressed Zeek/OxiWatch TSV logs. Do not mix file types or select multiple
captures or EVE files. Neither log viewer needs a capture, and both are memory-only.

The browser indexes at most 8,388,608 capture frames; without browser storage, the
uncompressed capture limit is 3 GiB. Larger captures may be constrained by the device or
storage quota. Use the CLI for captures that exceed these limits. Capture retention is
opt-in and does not apply to imported logs. An unrecognized or mixed selection does not
close an open capture. Recognized captures are still checked by the existing capture reader.

## Explore a capture

In **Help**, choose **System**, **Light** or **Dark**. System follows changes to the device appearance.
In Details, right-click a field or activate its **…** button to copy its value, add a column or preview
a filter. Applying the expression replaces the current filter. Escape cancels the preview.

All statistics tabs show the filter used for the current table. In I/O, point at a bar or use the interval slider
to inspect frame and byte counts. **Filter interval** adds timestamp bounds to the current filter. **Reset time range**
restores the original expression until you edit it. Counts can differ for out-of-order packets because the I/O
counter only advances, while time filters compare actual timestamps.

## Try a synthetic log

On the start screen or in **Open / Samples**, choose a log under **Try a synthetic log**.
Both examples are built into the app, including the standalone HTML. They use the same
local readers and limits as your own files. Neither example is linked to a capture or to the other log.

- **Zeek / OxiWatch · dns.log** is a UTF-8 TSV file with selected DNS columns.
  Search for `NXDOMAIN` to find two of four lookups. Select **query** to sort by name.
- **Suricata · eve.json** is UTF-8 JSON Lines with two alerts and a DNS event.
  Line 3 is deliberately truncated. Choose **Invalid lines** to find it or **Alerts**
  and sort by **Severity** to see the TLS alert first. In **Other events**, search for `NXDOMAIN`
  to find the synthetic DNS response (line 2).

Each **Download original** link saves the complete sample, including the invalid EVE line.
You can reopen it in the corresponding viewer. Closing the viewer leaves any open capture intact.

## Open existing Zeek logs

From the start screen (or **Open / Samples**), drop files or choose **Open files**.
Select one or more uncompressed default UTF-8 TSV logs (such as `conn.log` or `dns.log`) from Zeek or OxiWatch.
No capture is needed. The log viewer opens for a homogeneous log selection.
Each file must have a distinct `#path`, matching `#fields` and `#types`, and a `ts`
column of type `time` with a valid timestamp in every row. The header determines
the log type even after a file is renamed. Known schemas require their standard field types.
Other schemas such as `quic` appear as **Generic external log**. Their paths may
contain ASCII letters, digits, underscores, hyphens and single interior dots.
The viewer shows and sorts every generic column as original text. These rows are
ineligible for rules and provide no protocol analysis or reference validation.
One invalid file rejects the entire selection. A missing `#close` marks a snapshot.

Where supported, **Open Zeek folder** (or **Choose folder** inside the log viewer) selects all files in one folder. Use a folder
containing only logs. The browser may list files in subfolders, but the viewer
rejects a selection containing nested files before reading any file contents.
It does not skip unrelated files or filter by extension. To open just a subset,
use **Choose logs**. Both options use the same limits and replace the previous
log view, even if the new selection fails validation.

Use **Log** to switch files and **Contains** to find a literal, case-sensitive substring
of the original row or one selected field. Clear the search and choose **Find** to restore all rows.
Pages show up to 25 rows with original line numbers and TSV escapes. Select a column
heading to sort all matching rows, then select it again to reverse the order. Equal
values stay in file order. Select **Source line** to return to the original order.
Switching logs resets the search and sort.

Standard numeric columns sort plain decimal values without rounding timestamps or
large counts. In ascending order, unset values (`-`) come first, then decimals,
then other values as text. Extra fields use text order even if labeled numeric.
Sorting and searching affect only the view.
For known logs, **Source columns** lists missing standard fields and extra fields. **Download original**
saves the complete selected file, including its header, and suggests its original filename regardless of the search or sort.

The viewer accepts up to 16 files, 8 MiB per file, 16 MiB and 50,000 rows in total,
128 columns per file and 64 KiB per line. The Zeek viewer does not accept JSON or compressed logs.
Logs stay in memory until replaced or closed. Closing returns to the previous screen.
The log viewer is independent of any open capture. It does not run rules or link rows
to packets. Imported notices are existing results. For rule evaluation, see
[OxiWatch](oxiwatch.md).

## Open Suricata EVE alerts

Drop a file or choose **Open files** on the start screen or under **Open / Samples**.
Select one uncompressed UTF-8 JSON Lines file with an EVE `event_type` field near the
beginning. The filename can differ. The EVE viewer opens without a capture.
These are external results. The viewer does not run detection rules or associate events with
packets, OxiWatch notices or Zeek records. An empty alert selection cannot establish that traffic was safe.

**Show** switches between all lines, alerts, other event types and invalid lines. **Find**
matches literal text in the displayed fields, ignoring case. Select a heading to sort all matches,
then select it again to reverse the order. **Line** returns to source order. Times retain the original
offset and sort by instant, including up to nine fractional digits. Missing fields sort last.
Each page shows up to 25 rows.

An alert needs `event_type` set to `alert` and an `alert` object. Other event types retain common
fields. HTTP events additionally show the recorded method, numeric status and application protocol
(`http.http_method`, `http.status`, `http.protocol`); TLS events show the recorded `tls.version`.
These optional fields may be absent depending on sensor configuration. Missing values display as a dash;
malformed projected values invalidate the source line. Protocol details are read only from their own
event type, not from alert metadata. See the [Suricata EVE format](https://docs.suricata.io/en/suricata-7.0.11/output/eve/eve-json-format.html)
and [extended HTTP/TLS logging](https://docs.suricata.io/en/suricata-7.0.11/output/eve/eve-json-output.html).
DNS events also show the recorded message type and RCODE (not necessarily a response code:
Suricata 8 includes RCODE on requests). The **DNS query types** column shows the top-level
`dns.rrtype` in the Suricata 7/v2 format or the ordered, comma-separated `dns.queries[].rrtype`
values in the Suricata 8/v3 format. Repetitions are preserved; if any query type is missing,
the list is unavailable. A legacy answer without an explicit format version has no query-type
projection because its top-level RR may describe the answer itself. Query/answer and
request/response labels are left as logged; source/destination values are not reoriented: v3 responses log the responder as source,
unlike v2 responses. See [DNS logging changes for Suricata 8](https://docs.suricata.io/en/suricata-8.0.9/upgrade/8.0-dns-logging-changes.html).
Flow events show the recorded state and end reason (`flow.state`, `flow.reason`) and
directional packet and byte totals (`flow.pkts_toserver`, `flow.pkts_toclient`,
`flow.bytes_toserver`, `flow.bytes_toclient`). These are sensor-reported totals, not counts
computed from a capture by the viewer. The directions are Suricata's client/server directions;
the viewer does not add the separate bypassed subset, or infer totals or direction from other events.
Counters must be unsigned decimal integer tokens (no fraction or exponent), within the viewer's
unsigned 64-bit range (0 to 18,446,744,073,709,551,615). Values above JavaScript's safe-integer
limit (9,007,199,254,740,991) retain their exact decimal text and sort numerically, not lexically.
A malformed or out-of-range displayed counter invalidates that line instead of showing a rounded
total. Missing counters remain unavailable, distinct from zero.
See the [Suricata flow event format](https://docs.suricata.io/en/suricata-7.0.11/output/eve/eve-json-format.html#event-type-flow).
Anomaly events show the recorded category (`anomaly.type`), event name, detecting layer,
application protocol (`anomaly.event`, `anomaly.layer`, `anomaly.app_proto`) and optional
numeric `anomaly.code` (documented for unrecognized event types). The code remains limited to
unsigned decimal safe integers (0 to 9,007,199,254,740,991). These are external sensor observations, not OxiWatch
detections or imported signature alerts; no severity, packet reference or code meaning is inferred.
See the [Suricata anomaly event format](https://docs.suricata.io/en/suricata-7.0.11/output/eve/eve-json-format.html#event-type-anomaly)
and [EVE index](https://docs.suricata.io/en/suricata-8.0.8/appendix/eve-index.html).
Other event-specific fields are not yet projected. DNS query names, answers and grouped data,
payloads, anomaly packet headers, HTTP URLs/headers, TLS SNI/certificates, flow IDs, file paths in records and packet
references are not displayed or searched. Displayed metadata can still be sensitive.
The viewer keeps the selected file in memory only during inspection. Close or choose another file to clear it.

- The entire file is rejected above 8 MiB or 20,000 lines, including invalid lines.
- Lines over 64 KiB (excluding LF or CRLF) are marked invalid without decoding their contents.
  Other lines remain available with their original line numbers. The invalid count includes oversized
  lines and shows their subtotal. Choose **Invalid lines** to locate them. Alert counts exclude invalid
  lines, which could contain additional alerts.
- To find repeated JSON keys, choose **Invalid lines** and search for `duplicate key`.
  The subtotal counts each affected line once. A repeated key in the same object invalidates
  the entire record, even in nested metadata. The viewer cannot tell from its key count
  which value was overwritten. It shows neither the key nor the values. Malformed JSON and
  lines rejected before parsing are excluded from this subtotal.
- Blank, malformed or truncated records are marked by source line. More than 32 nesting
  levels or 1,024 object members per line, unsupported field types and displayed strings longer than
  1,024 UTF-16 code units also mark a line invalid. Timestamps, when present, need a date, time and
  explicit offset such as `2026-01-01T00:00:00.123456+0000` or `Z` in place of the offset.

## Verify local processing

1. Open the [hosted page](https://oxishark.org/) in a clean browser profile over HTTPS.
   Wait for **Works offline**. The service worker caches the app, including the built-in examples.
   Disconnect Wi-Fi or choose **Offline** in DevTools → Network and reload the page.
2. Clear the Network log, pick a capture and enter `frame.number == 1`. Try the examples too.
   Expect no network traffic. A `blob:` worker URL refers to bytes in the tab.
   With **Keep a local copy of the capture for my next visit** checked, the browser stores a private local copy when supported.
   Click **forget** to delete it. The offline app cache is separate from capture storage.
3. Alternatively, download [oxishark.html](https://oxishark.org/pkg/oxishark.html),
   disconnect, double-click the file and repeat the test. This version runs from `file://`, uses
   memory only, and requires neither a service worker nor a server.

To check just the standalone download, save
[oxishark.html.sha256](https://oxishark.org/pkg/oxishark.html.sha256)
beside `oxishark.html`. In that directory run `sha256sum -c oxishark.html.sha256`
(Linux) or `shasum -a 256 -c oxishark.html.sha256` (macOS). Check for
`oxishark.html: OK` before opening the file. If a deployment changed between
downloads, download both again. A checksum from the same host detects corruption.
To verify the publisher independently, compare with a build from a trusted
revision using the instructions below.

The page and its blob worker share a Content Security Policy (CSP) with
`default-src 'none'` and `connect-src 'none'`. The worker initializes Wasm directly from bytes.
The standalone file authorizes its inline CSS and script by SHA-256 hash. External links only
navigate when clicked. Browser-managed service worker installation and update checks on the
hosted page can contact the origin for static files. The worker caches a fixed list of assets,
never a user file. All of it (page, styles, script with the Wasm module, worker and examples inside,
manifest, icon) sits in one cache named after the build, so a page never mixes two builds. Online, a
navigation fetches the page from the network (revalidated) and the cache is the offline fallback.
A new build takes over as soon as it is cached, and an open page shows "A new version is available"
with a reload button; the page never reloads itself, so an open capture is not lost.

The CI browser check tests the built site, offline reload and the standalone file.
In each mode it monitors requests while a local capture is open, including
CSV and JSON export, capture downloads, conversations, endpoints and the I/O
chart. It checks pcapng, pcap and nanosecond pcap files byte for byte against
CLI output, using both downloads and an in-memory substitute for the system
file picker. It also compares filtered statistics and exported rows with the CLI
and exercises cancellation and empty results. A download leaves a separate copy
on disk that closing the capture does not remove.
A reverse proxy can modify the delivered HTML. In particular, keep the automatic injection of Cloudflare
Web Analytics off for this site (it is set to "Enable with JS Snippet installation", and the snippet is not
installed on these pages); otherwise the page attempts a third-party script that the policy blocks (see #62).
Set `Content-Security-Policy: frame-ancestors 'none'` at the HTTP edge to prohibit embedding.
Browsers ignore that directive in a meta tag. GitHub Pages does not configure this header
from the files in this directory.

## Layout

```
crates/oxishark-wasm   cdylib: `Session` (push a capture in chunks, set a display filter, scan, fetch rows) and
                       parse_capture(bytes) -> JSON (whole table at once; used by check.mjs)
web/                   index.html, app.js (virtual table, filter box, list of stored captures), legend.mjs and legend-ui.mjs (row-color legend chips), rules.mjs and rules-ui.mjs (user coloring rules), worker.js (reads the file, spools it to OPFS, scans with the filter, serves rows), store.js (stored captures in OPFS: manifest, forget, purge, eviction)
web/examples/          sixteen built-in examples: small.pcap, reassembly.pcap, retransmission.pcap, nxdomain.pcap, arp.pcap, icmp.pcap, ndp.pcap, dhcp.pcap, fragments.pcap, portscan.pcap, teardown.pcap, vlan.pcap, httppipe.pcap, tls.pcap, varied.pcap, bad.pcap (in git)
tools/wasm/            build.sh, check.mjs (Node), hostile.mjs (Node, memory of a hostile TLS capture), browser.mjs (Chromium), webkit.mjs (WebKit), together.mjs (runs their independent checks at the same time), measure.mjs (sizes and timings), serve.mjs (static server), stamp.py (deploy)
```

- The web build enables the optional `compression` feature of `oxishark-core` for
  the same libzstd and LZ4 decoders used by the CLI. Only `oxishark-wasm` depends on `wasm-bindgen`.
- `oxishark-wasm` has the same lints, except `unsafe_code = "deny"` instead of `forbid`: the `#[wasm_bindgen]` macro
  generates `unsafe` glue, and `forbid` cannot be relaxed locally. The crate's own code has no `unsafe`.
- Response format: `{"ok":true,"columns":[...],"rows":[[...],...],"warning":null|"..."}` or
  `{"ok":false,"error":"..."}`. Columns and cells are the same as in `oxishark table` (repeated fields joined with `|`).
- `cargo deny`: the transitive `unicode-ident` has the license `(MIT OR Apache-2.0) AND Unicode-3.0`, so
  `Unicode-3.0` was added to `deny.toml` (it is a build-time dependency of the macro; there is no such code in the `.wasm`).

## Building and checking

```
# Install Node.js with npm, Python 3, Clang with the wasm32 target and a compatible archiver.
# Tests also use the zstd command to generate archives.
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version =0.2.131 --locked   # same version as the wasm-bindgen crate
make wasm            # tools/wasm/build.sh -> web/pkg/ (not in git)
make wasm-check      # + cargo build --release + node tools/wasm/check.mjs and hostile.mjs
node tools/wasm/serve.mjs 8080   # http://127.0.0.1:8080/
node tools/wasm/browser.mjs corpus/synthetic/tcp_http.pcap shot.png   # needs playwright
node tools/wasm/browser.mjs --examples shots/   # clicks every example button, saves a screenshot of each in shots/
```

To compare workspace layouts, run the same `--examples` command on each
revision with separate screenshot directories. In CI, look in
`web-examples-shots/` in the `web` artifact. Match entries in `workspace.json`
and the corresponding PNGs by mode, viewport and state. Each starts from
a fresh Summary view of `varied.pcap` with no display filter, first with the
packet list alone and then with frame 1 open. The served page and offline
standalone HTML are measured separately at 1280×720, 1366×768 and 390×844.

`firstRowTop` is the distance from the top of the screen to the first fully
visible packet. `fullRows` excludes clipped rows and extra rows rendered
outside the scroll area. Compare `listHeight`, `rowHeight` and
`inspectorHeight` (the details and bytes panes) alongside the row count
to see where space was gained. All dimensions are in CSS pixels.

`check.mjs` runs Wasm in Node on every `corpus/**/*.pcap[ng]` and compares the table with the output of
`oxishark table` row by row, cell by cell, through `parse_capture` and through `Session.streaming()` with chunks of
1, 7, 64 and 4096 bytes and 1 MiB (plus every truncation point of the small files, rows and warning) (32 files, 1619 frames in the repository; with `corpus/generated`
and `corpus/detect` generated locally, 69 files and 57,935 frames: 0 differences). A file the CLI rejects must also be rejected by Wasm. In CI this is the `wasm-node` job, part of the aggregated browser check.

`hostile.mjs` streams a generated TLS capture whose Certificate messages hold thousands of four-byte certificates and
checks that Wasm memory stays under 8 times the capture (#903) and that filters on the certificates pick the CLI's frames.

### Verify a build

`make wasm` uses Cargo.lock, a matching wasm-bindgen CLI and the esbuild version locked
in `tools/wasm/package-lock.json`. The CI web artifact includes `web/pkg/oxishark.html` and
`web/pkg/SHA256SUMS`. The separate `oxishark-standalone` artifact contains only the HTML
and its adjacent checksum. For a release, use a successful CI run on the
release commit, extract this artifact, verify the pair and attach both files.

To compare with Pages, download [SHA256SUMS](https://oxishark.org/pkg/SHA256SUMS)
to a separate location. In a clean checkout of the revision in its header, use the listed
Rust, Clang, wasm-bindgen and Node versions and the same Linux build environment as Pages.
Run `make wasm` and compare the hash of the Wasm. For the whole site and the offline HTML,
reproduce the deployment stamping (asset URLs and the build line) **on a copy**, with `build` set
to the number after `# Build:` in that header:

```sh
site=$(mktemp -d)
cp -R web/. "$site/"
python3 tools/wasm/stamp.py "$site" "$(git rev-parse HEAD)" "$build"
(cd "$site" && sha256sum -c /path/to/downloaded/SHA256SUMS)
```

The browser build maps the local Cargo registry source directory to
`/oxishark-deps` in Rust source locations embedded in Wasm. The built module
is checked for the original path before bundling. To check independence from
the build directory, repeat the build with a different absolute `CARGO_HOME`
and compare the two sets of checksums at the same revision.

The page names its build at the bottom of the start page and under **Help**, for example
"OxiShark 0.0.3, build 426, commit 7004405f839a". The build number is the run number of the Pages
workflow, so it grows with every new run; the offline HTML downloaded from the site carries the
same line. A local or CI
build says "Development build". Stamping needs Python 3.11 or newer.

The versions in the header help reproduce a given build. Different compilers can produce
different bytes. For an independent check, use a trusted source revision.

## Examples ("try it with an example")

The sixteen buttons above the table (grouped under the headings TCP, DNS, Network, and Applications and mixed) use the bytes embedded at build time from `web/examples/`
and pass them to the same Worker as a file the user picks. The files are in git and are part of the build as part of
`web/` (`pages.yml` publishes the whole directory; `tools/wasm/build.sh` checks that they are present).

| File | Size | Contents | Source |
|---|---|---|---|
| `small.pcap` | 518 B, 5 frames | TCP handshake, HTTP GET and a 200 response: a convenient place to start | copy of `corpus/synthetic/tcp_http.pcap` (`gen_synthetic.py`) |
| `reassembly.pcap` | 5.5 KB, 28 frames | one HTTP connection with a GET and a POST whose requests and responses are cut into several TCP segments (inside header names and inside the body), so they can only be read after reassembly; `http.request` and `http.response` (and the other fields of a message) appear on its last segment, as in tshark | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/http_reassembly.pcap`, so the tshark comparison covers it |
| `retransmission.pcap` | 10.7 KB, 23 frames | a TCP download in which the second of seven segments is lost: three duplicate ACKs, a fast retransmission, and later a retransmission after a timeout (250 ms); rows with `tcp.analysis.flags` get the Warning color (legend chip `! Truncated or flagged by TCP analysis`) | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/tcp_retransmission.pcap` |
| `nxdomain.pcap` | 1.9 KB, 16 frames | eight DNS queries over UDP: normal answers, "no data" (empty answer, NOERROR), NXDOMAIN (three times, with the SOA of the zone), SERVFAIL and REFUSED; filter with `dns.flags.rcode == 3` | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/dns_nxdomain.pcap` |
| `arp.pcap` | 778 B, 13 frames | ARP: two who-has / is-at resolutions, a unicast refresh, two probes (sender 0.0.0.0) and an announcement, a gratuitous reply, and a request asked three times without an answer; filter with `arp.opcode == 1` | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/arp_resolution.pcap` |
| `icmp.pcap` | 2.1 KB, 19 frames | three pings (echo request and reply), then a UDP traceroute seen through the capture filter `icmp` (TTL exceeded from three routers and port unreachable from the target, each quoting the probe that caused it; the probes themselves are not in the file) and a host unreachable error; filter with `icmp.type == 11`. The probes are left out on purpose, see #649 and #650 | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/icmp_ping_traceroute.pcap` |
| `ndp.pcap` | 1.3 KB, 12 frames | IPv6 neighbor discovery: duplicate address detection (source `::`), router solicitation and advertisement (prefix, MTU, link-layer address), neighbor solicitation and advertisement (multicast and unicast), an unsolicited advertisement; filter with `icmpv6.type == 135` | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/ipv6_neighbor_discovery.pcap` |
| `dhcp.pcap` | 3.7 KB, 11 frames | a DHCP lease: discover, offer, request, ack; a unicast renewal; a request for the old address on another network that is answered with a NAK; a new offer; a release; filter with `dhcp.type == 5` or `dhcp.id == 0x3903f326`. No client identifier option (option 61) because of #606 | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/dhcp_lease.pcap` |
| `fragments.pcap` | 19 KB, 17 frames | IP fragmentation: three UDP datagrams of 3008 bytes (frames 1-3, 4-6, 7-9) and two ICMP echo messages with 3840 data bytes (frames 10-12, 13-15), cut into 1480-byte fragments, plus one incomplete UDP datagram (frames 16-17, the middle fragment is missing). The first datagram is in order; in the third the last fragment arrives first (frame 7), so the datagram completes on frame 9. The page and the CLI both reassemble by default (`ip.defragment`, #624): a complete datagram is shown on its last fragment (frames 3, 6, 9, 12, 15) with `ip.fragment.count == 3`, `ip.reassembled.length` and the UDP or ICMP fields read from the reassembled bytes; the earlier fragments and the incomplete datagram stay plain data with no upper-layer fields. Filters per fragment still work: `ip.flags.mf == 1`, `ip.frag_offset > 0`; `udp` selects frames 3, 6 and 9, `ip.fragment == 7` frame 9. Not shown: `ip.reassembled_in` on the earlier fragments (tshark prints it only with `-2`; neither the page nor the CLI computes it in the single pass). `-o ip.defragment:FALSE` on the CLI (the view without reassembly) has no switch in the page | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/ip_fragments.pcap` |
| `portscan.pcap` | 1.8 KB, 25 frames | a SYN scan of twelve ports from one source port: three open (SYN/ACK, then a reset), five closed (RST/ACK) and three filtered (no answer, the SYN is repeated after a second and flagged as a retransmission); filter with `tcp.flags.syn == 1 && tcp.flags.ack == 1` | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/tcp_port_scan.pcap` |
| `teardown.pcap` | 7.6 KB, 45 frames | four connections that end in different ways: an orderly FIN close after an HTTP exchange, a half-close (the client sends FIN, the server keeps sending), a reset in the middle of a transfer, and a receiver that advertises a zero window and later sends a window update (`tcp.analysis.zero_window`, `tcp.analysis.window_update`). The one-byte window probe is left out, see #658 | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/tcp_teardown.pcap` |
| `vlan.pcap` | 1.3 KB, 11 frames | frames in VLAN 10 and VLAN 20 (priority 5), an untagged frame (7), three double-tagged QinQ frames (8-10: provider tag 0x88a8 with VLAN 100, 100 and 200 around the 0x8100 tag of VLAN 10) and a priority tag (VLAN 0, priority 6, frame 11). The layers behind the tags are dissected. The page and the CLI give the same `vlan.id`, `vlan.priority`, `vlan.etype` and `vlan.dei` (6 of the 10 `vlan.*` fields tshark 4.2.2 registers are implemented, see [protocol coverage](protocol-coverage.md): `vlan.id`, `vlan.priority`, `vlan.etype`, `vlan.dei`, `vlan.len` and `vlan.trailer`; the last two are accepted in filters and match nothing on this file. Not implemented: `vlan.cfi` (unknown field in the page), `vlan.id_name`, `vlan.len.past_end` and `vlan.too_many_tags`) and `ieee8021ad.id` and `ieee8021ad.priority` for the outer tag (#657, closed); filter with `vlan.id == 20` (frames 5-6), `vlan.priority == 5` or `eth.type == 0x8100` (frames 1-6 and 11 only: the QinQ frames 8-10 have the outer type 0x88a8). For QinQ frames `vlan.id` is the inner tag and the outer one is under `ieee8021ad.*`; the untagged frame has no `vlan.*` value | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/vlan_qinq.pcap` |
| `httppipe.pcap` | 2.7 KB, 25 frames | one HTTP connection: three GET requests pipelined in a single segment (one frame, three `http.request.uri` values), their three answers (the last one in two segments), a chunked response (`Transfer-Encoding: chunked`, chunks cut across segments) and a POST with a chunked body; filter with `http.request` or `http.response.code == 201` | `gen_examples.py` (scapy, deterministic); also `corpus/synthetic/http_pipelining_chunked.pcap` |
| `tls.pcap` | 15 KB, 35 frames | two real TLS handshakes recorded against a local `openssl s_server` (self-signed certificate, no secrets): TLS 1.2 with SNI `example.com` (hello, certificate, key exchange, change cipher spec, encrypted application data, close alert) and TLS 1.3 with SNI `www.example.org`; filter with `tls.handshake.type == 1` or `tls.record.content_type == 23`. Only the plain parts are decoded, there is no decryption | built by `gen_examples.py` from `corpus/synthetic/tls12_443.pcap` and `tls13_443.pcap` (recorded by `gen_tls_dissect.py`), deterministic; also `corpus/synthetic/tls_handshakes.pcap` |
| `varied.pcap` | about 1.1 MB, 531 frames | real loopback traffic: HTTP (keep-alive, 404, POST, JSON, large responses), DNS (A, AAAA, NXDOMAIN), UDP (echo, ICMP port unreachable), TCP: connection refused and RST, ICMP ping, TLS 1.2/1.3 (`openssl s_server` with a self-signed certificate, curl and `openssl s_client`) | recaptured by `tools/corpus/gen_examples.py` (root, dumpcap, openssl, curl, scapy); only the container's local traffic and the names example.com / localhost |
| `bad.pcap` | about 22 KB, 182 frames | TCP retransmissions, duplicates and reordering of segments, frames truncated at various offsets, corrupted headers (IHL, lengths, TCP data offset, IP version, ethertype, a circular reference in DNS), random garbage | `gen_examples.py bad`, deterministic (scapy, seed 38) |

Regenerating: `python3 tools/corpus/gen_examples.py` (or with one of the names `small`, `reassembly`, `retransmission`, `nxdomain`, `arp`, `icmp`, `ndp`, `dhcp`, `fragments`, `portscan`, `teardown`, `vlan`, `httppipe`, `tls`, `varied`, `bad` after
the output directory). `varied.pcap` is rewritten from scratch each time, so its bytes differ; after
recapturing, run `node tools/wasm/browser.mjs --examples`. `reassembly.pcap`, `retransmission.pcap`, `nxdomain.pcap`, `arp.pcap`, `icmp.pcap`, `ndp.pcap`, `dhcp.pcap`, `fragments.pcap`, `portscan.pcap`, `teardown.pcap`, `vlan.pcap` and `httppipe.pcap` and `tls.pcap` are also in `corpus/synthetic/` (`http_reassembly.pcap`, `tcp_retransmission.pcap`, `dns_nxdomain.pcap`, `arp_resolution.pcap`, `icmp_ping_traceroute.pcap`, `ipv6_neighbor_discovery.pcap`, `dhcp_lease.pcap`, `ip_fragments.pcap`, `tcp_port_scan.pcap`, `tcp_teardown.pcap`, `vlan_qinq.pcap`, `http_pipelining_chunked.pcap`, `tls_handshakes.pcap`), so the oracle (`make oracle`)
compares them with tshark; the other examples are not in `corpus/` and the oracle does not compare them; `browser.mjs` checks the page's table against `oxishark table`.

## Display filters, virtual table, incremental scan

The filter box takes the Wireshark display filter language implemented by `crates/oxishark-filter` (the same engine
as `oxishark -Y`, and the same optimized evaluator `Filter::matches`, which is held to the reference evaluator's answers by differential tests).
A date without a zone is in UTC here, not in the zone of the browser: `frame.time >= "2023-11-14 22:13:20"`.

- **Keyboard shortcuts** are listed in filter help. Press F while the packet list has focus to move
  to the filter. Enter applies it when no suggestion is open. Escape dismisses suggestions first.
- **Suggestions**: type a prefix, or press Down to reopen the list at the cursor. Use Up/Down to
  navigate, Enter or Tab to insert and Escape to dismiss. The worker sends the Wasm registry once per
  capture. Address and port suggestions come only from rows already fetched for display (up to 64
  distinct values per field, cleared on close or replacement). An underline marks the parser's UTF-8
  error offset without moving the cursor or changing the last valid result.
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
- **No database**: the index is the per-frame offsets plus a compact per-frame summary (see "Per-frame summary"); a filter walks all the frames, but only dissects the ones the summary cannot decide.
- The worker code, Wasm and examples are bundled into `pkg/app.js`. Run `make wasm` after changing the JS sources.

`tools/wasm/browser.mjs` covers all of this in Chromium: the first rows and the total against `oxishark table`; 11 filters
against `oxishark -Y` on each example (counts and rendered rows); three invalid or unsupported filters; scrolling to the
middle and the end of the table; the DOM row count; column resizing; and a 40x concatenation of `varied.pcap` (21 240 frames,
about 45 MB). The check compares the frame numbers from the entire filtered JSON export, in order, with
`oxishark -Y`, including rows outside the visible window.

Run `OXISHARK_LARGE_TEST=1 node tools/wasm/browser.mjs --examples` for the large-file check (#33).
It repeats the records 200 times (106,200 frames, about 225 MB), checks the middle and last rows and
resizes a column. Once the first matching HTTP request appears while the scan is still running, the
test switches to a DNS filter. It prints the progress at cancellation and the longest gap between
animation frames. This test needs extra RAM for the CLI reference table and space for a temporary pcap.

## Saving the frames as a capture file (#226)

Open **Export** to check the applied expression. Typing filters the table as you edit.
**Apply filter** runs the expression again. **Clear filter** restores all frames.
An invalid expression leaves the last valid result in place. **Highlight matching rows**
adds a coloring rule using the expression and selected color. The count previews the match.

**Table data** downloads displayed rows as CSV or JSON. Expand the field count to see the
names. During a scan the download includes the results available at the time you click.

**Packet capture** includes original packet bytes, which can contain sensitive information
even when the table omits a field. Choose displayed or all frames and check the count.
The **Save** button writes them as pcapng, pcap
(microsecond timestamps) or pcap with nanosecond timestamps, like `oxishark -r in -Y filter -w out -F format`.
The button shows the number of frames and the exact size of the file before you save, and is disabled while a
filter scan or another save is running.

- **Writer**: `oxishark_core::save` is the CLI's writer, moved into the core crate; the browser build and
  `oxishark -w` produce the same bytes. Link type, snapshot length and (for pcapng) timestamp resolution come from the
  source pcap header. Ethernet snoop input uses a 262144 snapshot length and microsecond timestamps.
  A pcapng source (the CLI's `-w` copies its blocks instead) is written with a 262144 snapshot length and
  nanosecond resolution, and a capture reopened from browser storage has lost its pcap header, so it is written
  the same way. A capture mixing link types cannot be saved (an error names the frame).
- **Wasm API** (`crates/oxishark-wasm/src/session/save.rs`): `write_begin(format, filter)` (the filter text is
  independent of the table's filter) returns the file header; then, until `write_done()`, `write_plan(max_bytes)`
  says which bytes of the spool hold the next frames (`[offset, bytes, n]`; none in memory mode) and
  `write_step(bytes, base)` returns the next piece of output for the frames that pass; `write_progress()` and
  `write_end()` finish or cancel; `save_size(format, indices, all)` is the exact output size.
- **Constant memory**: the worker appends every piece to a temporary file in its own OPFS directory
  (`oxishark-save`, not the one of stored captures) through a synchronous access handle, so memory holds one step
  (8 MiB of captured bytes) whatever the number of frames. It checks the storage estimate first and refuses with
  the numbers when the file does not fit; a write the browser refuses (a private window that limits file
  storage) gives a clear error. Where there is no OPFS (file pages, some private modes) the file is built from
  memory chunks, which limits it to 1 GiB (the message says so).
- **Download**: where `showSaveFilePicker` exists it is opened first (it needs the click) and the temporary `File`
  is streamed into the chosen file; elsewhere (iPhone Safari) the page makes an object URL from the OPFS `File`
  and clicks a download link, which the browser reads from disk. The temporary file is deleted after the picker
  copy, ten minutes after a link download, at the next save, on close, and by the purge on page load (files older
  than one hour).
- **Check**: `tools/wasm/save.mjs`, run by `browser.mjs` (Chromium, with the picker stubbed and absent, memory
  fallback, low storage, cancel) and `webkit.mjs` (WebKit, no picker): every format with several filters, the
  downloaded bytes equal `oxishark -w` byte for byte, the size shown before saving is exact, and
  `oxishark table` reads the result back with the same number of frames.
## Exporting HTTP objects (#704)

**Export → HTTP objects → List HTTP objects** opens a dialog with the bodies of the HTTP requests and responses of
the capture: frame, host, content type, size and file name. **Save** downloads one object, **Save all as ZIP**
downloads every object in one ZIP file under the names in the list, and a click on a frame number shows that frame
in the packet list. The files are the ones `oxishark -r <capture> --export-objects http,<dir>` writes into a new
directory: the same names (numbered the same way) and the same bytes, chunked and compressed bodies undone. The
display filter does not apply, as it does not for the CLI. Everything is built in the browser; nothing is sent.

- **Wasm API** (`crates/oxishark-wasm/src/session/objects.rs`): `objects_begin()`, then `objects_step(budget)`
  (memory mode) or `objects_plan(max_bytes, max_frames)` and `objects_step_bytes(bytes, base)` (spooled mode) until
  `objects_progress()` says it is done; `objects_list()` gives the table as JSON, `objects_data(i)` and
  `objects_name(i)` one file. The objects come from `oxishark_core::objects`, the CLI's code, and are numbered
  with its `names::Names` as in an empty directory.
- **Worker and page**: `web/worker-objects.js` paces the pass like a statistics pass and packs the ZIP with
  `web/zip.mjs` (stored entries, no compression, CRC-32; the UTF-8 flag is set for names that are UTF-8, and a
  name cut inside a UTF-8 sequence is stored as bytes); `web/objects-ui.mjs` draws the dialog.
- **Memory**: the bodies stay in Wasm memory while the capture is open, at most 20,000 objects and 256 MiB; the
  dialog says how many more there are (the CLI writes them all).
- **Names**: the browser may change the name of a single download (a leading dot, a name cut inside a UTF-8
  sequence); the ZIP keeps every name exactly.
- **Check**: `tools/wasm/objects.mjs` (Chromium and WebKit) opens `small.pcap`, `varied.pcap`, `httppipe.pcap`,
  `reassembly.pcap`, `arp.pcap` and the CLI's `http_objects.pcap`, downloads every object and the ZIP and compares
  them with the files of `oxishark --export-objects http`, then checks the dialog at 390 px.

## Statistics tabs (conversations, endpoints, I/O)

Next to the packet table, the tabs **Conversations**, **Endpoints**, **Protocols** and **I/O** show what
`oxishark -z conv,<type>`, `-z endpoints,<type>`, `-z io,phs` and `-z io,stat,<interval>` print. The display filter of
the page applies to every tab, like `-z conv,tcp,<filter>`. The counting is the CLI's own code
(`stats::Table`, `hierarchy::Hierarchy` and `iostat::IoStat` in `oxishark_core`).

**Connections** shows one row per connection, the `conn.log` that the `oxiwatch` command writes
(`docs/oxiwatch.md`): endpoints, protocol, service, duration, bytes and packets each way, the connection state
as a coloured label (its meaning on hover) and the history letters as small chips (upper case: originator, lower
case: responder). A click on a row sets a display filter for that connection's packets; **Download conn.log**
saves the same text as `oxiwatch -r <capture> --stdout` (only the `#open`/`#close` times differ). By default, Connections counts only
frames that pass the display filter.

**Frames used (scope).** The Connections and Alerts tabs have a *Frames used* choice and a line that states the scope:
*Whole input* counts every frame of the input, as `oxiwatch -r` and `oxishark --ox-log` do. Opening a row replaces the display
filter with the filter for that row's packets. For example, with `dns.flags.response == 0` on `nxdomain.pcap`, the packet
list shows eight requests. Opening the single `DNS::NXDOMAIN_Storm` alert shows frames 3, 4, 7, 8, 15 and 16, including
the replies. *Frames matching the filter* counts only frames that pass the display filter. With the requests-only filter,
the replies are missing and the rule finds no storm. The rule library reports counts for the selected scope and flags
possibly incomplete results. Connections default to matching frames, Alerts to
the whole input; each tab keeps its choice. Downloads are made from the scope on screen: the whole-input text is what
`oxiwatch` writes for the capture, the matching-frames text is what it writes for `oxishark -r <capture> -Y <filter> -w
<new file>` (the page marks that on the button's tooltip). The scope applies to a pass over the input the page read, so it
follows the same read limits as the other tabs. The Wasm spec is `conn,<unix seconds>`, with `,fingerprints` after it for the columns of `oxiwatch --fingerprints` (the box above `ssl.log` and `ssh.log`, or a rule that names one); the seconds
are the page's clock for the `#open`/`#close` lines.

**Analysis options profile.** In Connections or Alerts, open **Analysis options profile** to preview and
download a JSON file containing only both scope choices and the fingerprint preference. Import the same
build's options-only JSON, review the three values and explicitly replace the current options. This
recomputes the selected view; the destination display filter, rules and capture are not included or changed.
Rules may require fingerprints even when the preference is off. Changing the capture, tab, filter or
scope invalidates a pending preview; a new capture resets scope defaults. The temporary Overview evidence
view does not offer profile transfer.

The CLI hint next to each download uses `CAPTURE.pcap` as a placeholder for the original file. It shows
`oxiwatch -r CAPTURE.pcap --stdout --log conn` for the full connection log and follows the selected log and its
fingerprint columns. For Alerts it uses `--rules crates/oxiwatch/rules/builtin.rules` from the same version of OxiShark.
With different rules, reproduce the enabled rules and any referenced lists separately. If the browser reports a read
warning or lost state, the results may be incomplete and the hint omits the command. A nonempty filter in matching
scope also hides the command. Save the filtered capture first, since applying `-Y` to `oxishark --ox-log` alone
still logs the entire input read.

The **Log** picker of the tab shows the other logs of the same pass: `dns.log`, `http.log`, `ssl.log`, `x509.log`, `files.log`, `ftp.log`,
`ssh.log`, `dhcp.log` and the three NTP logs (`ntp.log`, `ntp_control.log`, `ntp_private.log`), each with its row count (a
log without rows cannot be picked). A protocol log is shown with Zeek's own column names and cells, sortable
(numeric columns by value), with a download button (**Download dns.log** and so on) for the text of `oxiwatch -r <capture> --stdout --log
<name>`. A click on a row sets the display filter of its connection (found by the row's `uid`; a `dhcp.log` row,
whose `uids` can name several connections, selects them all; an `x509.log` row, which names no connection, selects
the first one whose chain in `ssl.log` lists its fingerprint). `tools/wasm/connections.mjs` checks every log
against `oxiwatch` on every capture of `web/examples` and on captures with SSL, FTP, SSH, DHCP and NTP traffic, in
Chromium and WebKit, on a desktop and a 390 px phone screen.

**Alerts** shows the `notice.log` of oxiwatch rules on the logs of a pass over the whole input by default (see Frames used above;
the Connections tab defaults to the frames matching the display filter, so switching between the two tabs counts again
unless both have the same scope; a new capture starts with these defaults again): the built-in rules of `crates/oxiwatch/rules/builtin.rules` (a port scan, an
NXDOMAIN storm, repeated failed connections), each with a switch that the browser remembers, and rules of the user's
in the `oxiwatch --rules` format. A click on an alert sets a display filter for the connections of the log rows it
counted; **Download notice.log** saves the same text as `oxiwatch -r <capture> --rules <file> --stdout --log notice`.
An alert over other alerts, or of a sequence, has a **combined** button that lists what is behind it. **List files**
picks the files that the user's rules name in `set .. from "<file>"`; they are read in the page and sent nowhere.
The Wasm call is `Session::stats_notices(off, on, custom, list_names, lists)` after a finished `conn` pass. `tools/wasm/alerts.mjs` checks it
against `oxiwatch` in Chromium and WebKit (see "Built-in rules" in `docs/oxiwatch.md`).

**Problems** is an expert-info style summary: one pass counts, among the frames that pass the display filter,
the frames each group's display filter matches: malformed frames (`_ws.malformed`), frames cut by the capture
length (`_ws.short`), bad ICMP/ICMPv6 checksums, TCP lost and ACKed-but-unseen segments, out-of-order segments,
zero window, window full, resets (`tcp.flags.reset == 1`), retransmissions (plain, fast, spurious), duplicate ACKs,
keep-alives, DNS response codes (NXDOMAIN, SERVFAIL, others) and HTTP 4xx/5xx. Each group shows its severity
(Error, Warning, Note: tshark's expert level where `tshark -z expert` reports the condition, with its summary text),
its count and its filter; a click applies the filter (within the page's filter, if any), so the packet list then
shows exactly that many frames. The group list is `problems::GROUPS` in the `oxishark-filter` crate; the spec is `problems`.
`tools/wasm/problems.mjs` checks every count against `oxishark -Y <filter>` on the example captures, the click and
the 390 px layout.

**More statistics** runs the CLI's other `-z` statistics, chosen in a picker: `plen,tree`, `ptype,tree`,
`ip_hosts,tree`, `ip_srcdst,tree`, `dests,tree`, `ip_ttl,tree` and their IPv6 forms (`ipv6_ptype`, `ipv6_hosts`,
`ipv6_srcdst`, `ipv6_dests`, `ipv6_hop`), `icmp,srt`, `icmpv6,srt`, `dns,tree` and `hosts`. The counting is the CLI's
own code (`lengths::Lengths`, `lengths::Types`, `lengths::DnsTree`, `stats::IcmpSrt` and `stats::hosts_report` in
`oxishark_core`), so the text shown is what `oxishark -r <capture> -q -z <statistic>[,<filter>]` prints; a tree
also shows as a table and **Download text** saves the text. The display filter applies as the statistic's filter,
except for `ptype,tree` and `hosts`, which take none (the page says so). `hosts` lists the names that A, AAAA
and PTR records in the capture gave addresses, the text of `-z hosts`; a click on a host shows its packets and the A and AAAA
records with it. Where the CLI refuses a statistic (`dns,tree` takes only single plain UDP IN A or AAAA
queries so far) the page shows the same message. The Wasm specs are the `-z` names (`hosts;<capture name>` for
`hosts`). `tools/wasm/more-stats.mjs` compares the text with the CLI on the examples and corpus captures with and
without a filter, in Chromium and WebKit, and checks the 390 px phone layout.

**Protocols** shows each protocol under its parent, in order of first appearance.
Counts include descendants. Bytes use the reported frame length. A protocol can appear
under several parents. Each path has its own totals. A pass stops if more than 20,000
rows would be needed. Narrow the display filter to reduce the tree. The summary can
skip definite nonmatches. Matching packets still need their full protocol chain.
The [CLI limitations](https://github.com/vchernoy/oxishark/issues/199) apply.

- **Wasm API** (`Session`): `stats_begin(spec, filter)` (`spec` is `conv,tcp`, `endpoints,eth`,
  `io,phs`, `io,stat,1`, `plen,tree`, ...), then `stats_step(budget)` (memory mode) or `stats_skip(budget)`,
  `stats_plan(max_bytes, max_frames)` and
  `stats_step_bytes(bytes, base)` (spooled mode, bytes read back from OPFS like the filter scan),
  `stats_progress()`, `stats_result()` (JSON), `stats_cancel()`. A new filter, tab, type or interval
  cancels a running pass; the worker serves other messages between two steps.
- Filtered conversations and endpoints skip dissection when the frame summary rules out a
  match. The first input timestamp still sets the origin. I/O counts frames and bytes
  directly from the index when the summary determines the filter result and guarantees
  the I/O tap sees the frame. Even nonmatches advance the interval clock. ICMP errors
  with a truncated quote can miss the tap, so both ICMP families, incomplete summaries
  and uncertain matches use full dissection for I/O. Before each OPFS read, `stats_skip`
  consumes consecutive indexed results within the step budget. Use `?summary=off` to compare
  with full dissection. The page shows progress and a cancel button in either mode.
- **Memory**: a table keeps one row per conversation or endpoint, at most 20,000; past that no new row is
  made and the page says the table is truncated (use a filter). An I/O pass keeps one counter pair per
  interval that holds a frame and stops with a message past 20,000 of them (choose a larger interval).
  Frames are never kept.
- **Chart**: packets or bytes per interval as an inline SVG (no library, no external request, the strict
  content security policy is unchanged); many intervals share a pixel column.
- **Check**: `node tools/wasm/stats.mjs chromium|webkit` compares every cell of every table with the CLI
  on the examples and corpus files, with and without a filter, and checks the phone layout.
- Expert info is still pending.

## Follow stream (#700)

**Follow TCP stream** (or **Follow UDP stream**) in the packet inspector, and the **Follow** button at the start
of a row of the Connections tab and of the TCP and UDP Conversations tables, open a dialog with the payload of
that stream as one text: what `oxishark -q -z follow,<proto>,<mode>,<target>` prints, with node 0's chunks in
red and node 1's in blue (node 0 sent the stream's first packet). **Show** switches between ASCII, a hex dump,
raw hex and YAML without reading the capture again; **Direction** keeps one node's chunks (the hex offsets stay
those of the whole stream); **Filter on this stream** sets the display filter (`tcp.stream == N`, or both
directions of a UDP endpoint pair) and shows the packets; **Download** saves the whole text in the chosen form.
The inspector follows a TCP segment by `tcp.stream` and a UDP datagram by its two endpoints; a Conversations
row follows its two endpoints (`-z follow,tcp,<mode>,<a:p>,<b:q>`). A TCP Connections row follows the numbered
stream of that row, limited to its first and last frame, with reassembly starting within those bounds.
OxiWatch can split rows on connection timeouts even when they belong to the same `tcp.stream`, so following
just the number would include another row's payload. The dialog names the frame range and **Filter on this
connection** selects that range of the numbered stream. A statistics filter can hide a new SYN and group
packets from multiple numbered TCP streams into one row. If any counted packet has a different or unknown
stream, Follow is disabled rather than guessing: narrow the filter or follow an individual packet. UDP row
handling is unchanged.

The selection, the TCP reassembly (retransmissions, overlaps, segments out of order, holes declared lost) and the
text are `oxishark_core::follow`'s, the code of the CLI, so the dialog and the download equal the CLI's output
for the same capture when following a whole stream. A TCP Connections row is explicitly a frame-bounded view
instead of the whole stream. The worker walks the frames like a statistics pass (`web/worker-follow.js`): in spooled
mode it reads back only runs of frames the index cannot rule out (for a numbered TCP stream, the frames of that
stream). It keeps the stream's payload, at most 32 MiB (past that the dialog says the end is missing), and draws
at most 2 MiB of text (the download has all of it). The stream numbers are the packet table's: the first piece of a fragmented IPv4
datagram that carries TCP takes one, as with the CLI's `-o ip.defragment:FALSE`, not as with its default (the table above reassembles, but the stream numbering of the TCP follow dialog does not follow it yet; see the `fragments.pcap` row)
([#715](https://github.com/vchernoy/oxishark/issues/715)).

- **Wasm API** (`Session`): `follow_begin(spec)` (`tcp,<tcp.stream>`, `udp,<n>` or
  `tcp|udp,<host:port>,<host:port>`) or `follow_connection_begin(spec, first, last)` for a numbered TCP stream
  limited to an inclusive one-based range, then `follow_skip`, `follow_step`, `follow_plan`, `follow_step_bytes`
  and `follow_progress` as for statistics, then `follow_text(mode, peer, max_bytes)` (JSON: header, chunks with
  their node and frame, closing bar, the display filter, the nodes) and `follow_download(mode)` (the whole
  text); `follow_cancel()` drops it.
- **Check**: `node tools/wasm/follow.mjs chromium|webkit` opens the dialog from the inspector (TCP and UDP) and
  from Connections and Conversations rows, compares whole-stream output with the CLI and checks bounded TCP
  Connections rows with reused ports (including a timeout split within a numbered stream), checks the direction
  filter and **Filter on this stream/connection** against `oxishark -Y`, and checks the dialog on a 390 px phone
  screen.

## Row-color legend (clickable chips)

The legend above the table has one button per row color (DNS, HTTP, TCP, UDP, ARP, ICMP and the warning color). Tapping
a chip puts its filter into the filter box and applies it; tapping the pressed chip again removes it. If the box already
holds a chip's filter, tapping another chip appends it with `||` (`(...dns...) || (...arp...)`), so no Shift key is needed
on a phone, and tapping a pressed chip removes only its part. A chip is pressed (`aria-pressed`) exactly when its filter is
one of the top-level `||` operands of the box, so typing by hand keeps working and the chips follow the text.

- **Decision: exact-color filters, not plain protocol filters.** A plain `tcp` filter would also list HTTP, DNS-over-TCP
  and warning rows, which have other colors. The filters in `web/legend.mjs` follow the precedence of the row color
  (`classify`): a warning (`tcp.analysis.flags || frame.cap_len < frame.len`) wins over any protocol, then ARP, ICMP
  (`icmp.type || icmpv6.type`), DNS (`dns.id`), HTTP (`tcp.srcport && (http.request.method || http.response.code)`),
  TCP (`tcp.srcport`), UDP (`udp.srcport`). They test the same fields the table cells show, not protocol names (`http`
  also matches frames without a request line or status code). Each filter is parenthesized, so `||` composes them.
  SSDP fills the HTTP fields over UDP: such a row has the UDP color and chip, and its Protocol column says SSDP.
  mDNS and LLMNR fill the DNS fields: their rows have the DNS color and chip, and the Protocol column names them.
- **The warning chip works.** `tcp.analysis.flags || frame.cap_len < frame.len` compares two fields; the CLI, the Wasm
  filter and tshark agree on it (`tools/oracle/filters.py` runs every chip filter against tshark on the synthetic and
  loopback corpora), so no filter-language gap was found.
- **Counts** (`TCP 1,240`) are for the whole capture, whatever the table's filter is. They are taken while the capture is
  indexed (`Session.set_count_filters` and `filter_counts`, `crates/oxishark-wasm/src/session/legend.rs`): the frame is
  dissected then anyway, so counting adds only the evaluation of seven filters on fields already at hand, no extra pass
  (about 0.3 ms per 1 000 frames measured in Node; a stored capture reopened from browser storage is counted the same
  way). The counts arrive in the `opened` message.
- **Speed of a tap**: it is an ordinary filter scan; the per-frame summaries decide what they can and only the other
  frames are dissected, like any typed filter.
- **Phone layout**: chips are at least 44 x 44 px and wrap onto several lines (`tools/wasm/mobile.mjs`).
- **Checks**: `tools/wasm/legend.mjs` (run by `browser.mjs` in Chromium and by `webkit.mjs` in WebKit): the rows
  `oxishark -Y '<chip filter>'` selects equal the rows whose color class is the chip's, on the examples and every
  synthetic and loopback capture; in the page, a tap shows exactly those rows, a second tap clears, chips compose with
  `||`, follow typed text, and every count equals the CLI's.

## Coloring rules (user rules, like Wireshark's Coloring Rules)

Next to the filter box, **Highlight** makes a rule of the current filter text and a color from the picker (a palette of ten
colors that works on light and dark themes, text contrast at least 4.5:1). Matching frames get the color but **stay in the
table** (nothing is filtered out). The **Coloring rules** section below the filter lists the rules (name, filter, color,
on/off, move up/down, delete) and lets you edit them. `tshark` itself has no such thing (`--color` only applies the default rules).

- **Precedence (decided and documented here):** the first enabled rule, from the top, that a frame passes gives its color.
  User rules win over the built-in protocol colors and over the Warning color, so "show these in blue even when TCP analysis
  flags them" works. The gutter badge still names the protocol. Highlight puts the new rule at the top, as Wireshark's
  "Colorize with Filter" does.
- **Storage: local only.** The rules are kept in this browser's `localStorage` (key `oxishark.rules`: name, filter text,
  color, on/off). They are never sent anywhere and the strict content security policy is unchanged (`connect-src 'none'`).
  They are not part of a stored capture, and clearing site data removes them. See [privacy](privacy.md).
- **Invalid expressions** are refused with the filter box's own message and "did you mean" names (the same parser,
  `check_filters` in the Wasm module) and are not saved. A saved rule that stops parsing (a field renamed by a newer version)
  is marked on its row and never matches.
- **Cost.** Colors are worked out for the rows being shown only: when the page asks for the rows of the visible window
  (which are dissected for their cells anyway) the worker also returns, per row, the index of the first rule it passes
  (`Session.rule_colors` / `rule_colors_bytes`). The cost is the number of rules times the number of rows drawn (about
  50 to 100 rows), with no pass over the capture and no row dropped. Rows fetched before a rule change are discarded
  and fetched again.
- **Cap: 20 rules.** Each costs a filter evaluation per row drawn and a count pass; the page says so when you try to add
  a twenty-first.
- **Legend chips and counts.** Every enabled rule also gets a chip after the built-in ones. Tapping it filters by the rule's
  expression, in parentheses, like the other chips (they compose with `||`). The chip's count is the number of frames
  the expression matches in the whole capture (what the same text as a filter shows), also those that an earlier rule
  colors. Counting is a separate pass (`Session.count_begin`, `count_plan`, `count_pending`, `count_take`): one rule
  at a time, in steps of about 25 ms, between other messages, so the display filter, scrolling and statistics stay
  responsive; the summaries decide what they can and only the other frames are dissected (read back from OPFS in
  spooled mode). Any change of the rules, opening or closing a capture stops the pass at its next step. A chip has no
  count until its own pass completes.
- **Phone layout:** the editor is a collapsible section below the file block and the filter; controls are at least
  44 x 44 px and wrap, with no horizontal overflow (`tools/wasm/mobile.mjs`).
- **Checks** (`tools/wasm/rules.mjs`, run by `browser.mjs` in Chromium and by `webkit.mjs` in WebKit, plus a large capture in
  `browser.mjs`): for several rules on the examples and the corpus file, the rows that carry a rule's color are exactly
  the frames `oxishark -Y '<expression>'` selects, less those of the rules above it (first match wins, user over
  built-in, also over the Warning color); chips, taps and counts equal the CLI; on/off, order, color, name, edit and
  delete; invalid expressions give the filter box's message and save nothing; the rules survive a reload; the cap; no request
  other than local GETs. The rows are drawn in the layout Summary, and those of the smallest example with All fields (#1201).
  On a large capture a newer rule cancels the older count, and a display filter is answered meanwhile.

## Table columns and time format (#225)

Open **View → Columns** to switch layouts. **Summary** shows the frame number, time since the first captured
frame (even after filtering), source, destination, protocol, wire length and a short description. Hover over a length
to see captured bytes. A dash marks unavailable data. Summary exports the complete raw table with epoch time.
A DNS answer with an error starts its description with the response code (`No such name · A wwww.example.com`).

On a screen up to 620 px wide (a phone), Summary draws each frame on two lines: number, time, protocol and
source → destination on the first, the description on the second, so the table needs no sideways scroll. Length
stays in the details and the export. All fields and Custom keep the wide table, which scrolls sideways inside the
packet list. At that width **Clear filter**, **Apply filter**, **Highlight**, **View**, **Export** and the row colors
fold behind **More** next to the filter box, so the list gets most of the screen; typing still filters and Enter
applies. `tools/wasm/mobile.mjs` checks this in Chromium and WebKit at 390, 360 and 320 px (#698).

**All fields** shows the columns of `oxishark table`. **Custom** recalls your last column selection, or starts
with a short list. Choosing a different time format in Summary opens All fields.

- **Portable columns.** With a capture open, choose **Download column JSON** to save just the applied
  preset, ordered field names and time format. This excludes packets, filters, rules, named layouts and
  the temporary reference frame. Field names can reveal what you are investigating. Review them before sharing.
  In a second copy of the same build, open a capture, choose **Preview column JSON** and check the settings.
  **Replace columns and time** changes the current preferences and the layout of future CSV and JSON exports.
  Cancel leaves them unchanged. Changing the layout or capture discards a pending preview.
  The file must be UTF-8 JSON (at most 16 KiB) with the same application version and full commit ID.
  These controls appear on the stamped site and its offline HTML, and stay hidden on unstamped builds.
- **Named layouts.** Open View → Columns. Adjust the widths by dragging the edges of the headings.
  Choose Compact (20 px) or Comfortable (30 px), then enter a name and choose Save new. Load restores
  the columns, time format, widths, density, inspector split and open panes. Use Reset view to return to
  Summary and Compact without deleting layouts. Changing the density keeps the list virtualized.
  Existing custom columns remain available. Saving a layout never includes the current display filter.
- **Columns.** Search the supported fields (the same names `-T fields -e <field>` takes, and the endpoint selectors such as
  `ip.addr`), **Add** them, move them up or down, remove them. **Short list** picks a set that suits a phone (frame
  number, time, length, addresses and ports); **Reset to every field** clears the custom list and opens All fields. At most 32 columns. The
  details panel has a **+ column** button on every field line. The first field added from the default starts the short list.
- **Time reference.** Select a packet (or focus the list and press Enter, then use the arrow keys).
  Choose **Set time reference** in the details pane. **Summary** uses its time column for signed
  offsets (Δt). **Custom** and **All fields** add a temporary **Time from reference** column
  on the left, even if you omit or format the epoch field. The banner identifies the reference frame
  and its original timestamp. A dash means the packet has no verified timestamp.
  Filtering out the reference frame keeps the same zero. **Reset time reference** or opening a
  capture clears it. The offset is display-only and never enters saved layouts, CSV, JSON or packet exports.
- **Align clock** (optional). After setting a reference, open **Align clock** and enter the UTC
  date and time that frame should show, for example `2026-01-01T08:00:00.123456789Z`. The final
  `Z` is required. Omit the fraction or use one to nine digits. **Apply UTC** adds the difference
  between the target and the original frame time to each displayed timestamp. The banner shows
  the file, reference frame, original epoch, signed offset and target. **Aligned UTC** replaces
  the signed display. A dash also covers results outside years 0000–9999. **Show Δt** returns to
  offsets from the same frame. To compare two clocks, open the files in separate tabs and assign
  the same UTC time to corresponding frames. This constant offset does not correct clock drift,
  change filter results or alter exports. Changing your local time zone does not adjust the offset.
- **Time format.** The time column (`frame.time_epoch`) defaults to nine fractional digits. Choose
  `e` to use each packet's recorded precision or `r` for seconds since the first timestamp.
  `d` measures time since the preceding packet, including hidden packets. `dd` uses the preceding
  displayed packet and leaves the first visible time blank. Scrolling and exporting keep the
  same filter order. For absolute times, choose `a`, `ad`, or `adoy` for the browser's local clock,
  calendar date and time, or year and day of year with time. The UTC equivalents are `u`, `ud`,
  and `udoy`. Local time uses the browser's offset at each timestamp (UTC outside the JavaScript
  date range). Untimed records have blank formatted times.
- **Precision.** New stored copies retain each timestamp's precision, including mixed pcapng
  interfaces. Earlier copies use the capture-wide digits from the manifest when available.
  Without that information, the fallback is nine digits if any row has sub-microsecond precision
  and six otherwise. Reopen the original capture to recover precision missing from older copies.
- **Cells** come from the Wasm module (`Session.set_columns`, `set_time_format`): the same fields as the table, so a
  column costs the dissection of the rows drawn, as before. Colors still use hidden extra fields (protocol, ports, flags,
  lengths) so a short list does not change them. In Custom and All fields, JSON and CSV exports use the shown columns and time format.
- **Packet command.** In **Packets**, choose **Custom** columns, then open **Export → Packet command**.
  Choose **TSV** (default) or **Quoted CSV**. The POSIX command uses the last successfully applied
  filter and the visible fields in order. A rejected edit stays out of the command. If you include
  `frame.time_epoch`, choose raw epoch time. Review the filter for private values before copying.
  Replace `CAPTURE.pcap` with the shell-quoted path to the same file.
  The command writes a header and joins repeated values with `|`. Quoted CSV uses
  `-E separator=,` and `-E quote=d`. Use the default `OXISHARK_COMPAT=4.6` for doubled quotes.
  The CLI escapes backslashes and control characters and writes LF line endings. The separate
  **Download table** choice still produces browser CSV or JSON.
  The packet command is not a log or alert command: on **Connections** and **Alerts**, it remains
  disabled for both whole-input and matching-frame scopes. Use the log's own reproduction guidance
  when available. A display filter alone does not restrict CLI logs; save the filtered capture first
  to reproduce a matching-frame log.
  **CLI tool** defaults to OxiShark. Selecting **TShark 4.6.4 (verified subset)** offers only
  raw TSV for the exact filter and ordered field lists verified on the committed DNS and split
  HTTP examples, with name resolution disabled. Check your local version with `tshark --version`.
  Other captures, settings and versions may differ; unverified combinations leave the preview
  empty and copying disabled. The exact filter → ordered custom fields combinations (raw TSV) are:
  - `dns.flags.rcode == 3` → `dns.qry.name`, `frame.number` (nxdomain.pcap).
  - `http.request.method` → `http.request.uri`, `frame.number`, `http.request.method` (reassembly.pcap).
  - `http.request.method` → `frame.number`, `tcp.segment`, `http.request.method` (reassembly.pcap).

  Switching tools does not change the applied filter or download format. If the clipboard is
  unavailable (including offline HTML), copying selects the command for manual copy instead.
- **Storage: local only.** The preset, current columns and last custom list use `oxishark.preset`, `oxishark.columns` and
  `oxishark.custom` in localStorage. Reset clears the list. Clearing site data also resets the preset. See [privacy](privacy.md).
- **Phone layout:** the controls are at least 44 x 44 px and nothing overflows (`tools/wasm/mobile.mjs`).
- **Checks** (`tools/wasm/columns.mjs`, run by `browser.mjs` in Chromium and by `webkit.mjs` in WebKit): the rows and the JSON
  and CSV exports equal `oxishark -T fields -e <fields>` cell by cell for the short list, added, moved and removed columns;
  the time column equals the time line of `oxishark -x --hexdump time -t <format>` for every offered format; colors are
  unchanged; the choice survives a reload; the details action; the limit of 32; reset; no request other than local GETs.

## Resolve names (#705)

Open **View → Resolve names** to choose which names the table shows, as `oxishark -N` does
(see [name resolution](name-resolution.md)):

- **MAC vendors** (on by default, like the CLI and tshark): Source and Destination of frames
  without IP addresses, and the `eth.src_resolved`, `eth.dst_resolved` and `eth.addr_resolved`
  columns, show `Broadcast`, `IPv4mcast_fb` or a vendor label such as `VMware_ab:cd:ef`.
- **Port names**: Info shows `http (80)` instead of `80` (IANA registry), as in the CLI's `-N t`
  protocol labels. Port columns keep the numbers, as `-e tcp.srcport` does.
- **DNS names**: IP addresses that a DNS answer in the capture names (A and AAAA records from UDP
  port 53) show that name in Source, Destination and the `ip.*_host` columns. The page reads every
  answer first, in one pass like a statistics pass, so a name also labels packets before its
  answer; the CLI's `-N nd` labels only the packets after it.

The names come from tables built into the Wasm module and from the capture itself; nothing is
looked up on the network. Filters, coloring, the details panel, the statistics tabs and the CSV
and JSON exports keep the numeric values. The vendor and port tables add about 560 kB to the Wasm
module (320 kB gzipped; 1.72 MB to 2.28 MB when it was added). The choice is kept in local storage
(`oxishark.names`). Checks: `tools/wasm/names.mjs` (Chromium and WebKit, desktop and a 390 px
phone screen) compares Source, Destination and Info with `oxishark -T fields -e eth.*_resolved`,
`-N t` and `-N nd`, toggles each option, reloads and checks the touch targets.

## Large files and browser storage (OPFS)

The worker detects compressed pcap and pcapng by content, regardless of
the file name. It feeds 16 KiB gzip slices to the browser's
`DecompressionStream("gzip")`. For zstd it passes 128 KiB slices to
`ZstdStream` inside the local Wasm module and drains at most 128 KiB per
call. The decoder accepts concatenated and skippable frames and checks
content checksums where present. Its window can take up to 128 MiB.
For LZ4 the worker feeds 128 KiB slices to the CLI decoder through a
buffer that holds a complete block (up to 4 MiB) before decoding it.
Standard frames can be concatenated. Legacy streams and external dictionaries
are unsupported. All three codecs work offline. In standalone HTML the page
reads the requested file slices and transfers their buffers to the worker
through a local MessageChannel. This also works when WebKit blocks Blob
reads in workers opened from a local file. Progress reports expanded MiB and
frames because the final size is unknown. The memory limit applies to
expanded data. When OPFS runs out of space, the worker retries in memory
without evicting older captures to accommodate an unknown size. With
**Keep a local copy of the capture for my next visit**, OPFS stores frame records as usual. The IndexedDB
fallback copies the original compressed bytes and decompresses again on
reopen. A decoder error stops the import and discards the partial spool.
On browsers without gzip support, decompress gzip locally first or use the CLI.

For uncompressed files the worker reads 4 MiB slices
(`File.slice().arrayBuffer()`) and pushes each slice into `Session.push`; the same parser (`ChunkParser` in
`oxishark-core`) that the CLI uses keeps only the bytes of the unfinished record. What happens to the captured bytes of
each complete frame depends on the storage mode, which the page shows under the filter box:

| | `opfs` (preferred) | `memory` (fallback) |
|---|---|---|
| Wasm API | `Session.spooled()` | `Session.streaming()` |
| frame bytes | spooled to a file in the Origin Private File System | copied once into 1 MiB arena segments in Wasm memory |
| Wasm memory | the index only: one 48-byte `Meta` per frame (number, timestamp, original length, link type, offset, length, conversation note) and a 40-byte summary, plus conversation fields: 112 bytes for each TCP frame, 24 for a UDP datagram or an echo reply | the index plus the bytes of all frames |
| scan / rows | the worker reads the bytes back from OPFS and hands them to Wasm, which dissects them again | dissect straight from the arena |
| limit | storage quota, and 8 388 608 frames (`MAX_FRAMES`) | 3 GiB (`MAX_BYTES`, Wasm linear memory is 4 GiB) |

**Single-buffer imports.** Calling `new Session(bytes)` copies the input into Wasm.
The parser consumes 64 KiB chunks so its input buffer need only hold a chunk and
any incomplete record. The in-memory store grows in 1 MiB segments, with a
dedicated segment for larger frames. This reduces space lost to vector growth.
Linear memory includes the input, parser buffers, stored bytes, index and allocator
slack. It stays at its high-water mark after temporary buffers are freed.

With `python3 tools/bench/gen.py bench-data/gen_20000.pcap 20000` (8,513,808
bytes), three fresh Node processes per build measured 40 MiB before and 28.75 MiB
after this change immediately after construction. The index remained 4,521,984
bytes. This measures the Wasm memory buffer, not the process RSS. Opening times
varied under load. The summary now uses the binary addresses of the innermost IP
header when available and verifies the resulting fields against their original text.

**Spooling.** After each `push` the worker calls `Session.take_spool()` (for each frame parsed by that push a
24-byte record header (32 bytes with section and interface IDs, one more byte for uncommon precisions or untimed records), then its captured bytes; no pcap headers) and writes them to the spool file through a
synchronous access handle (`createSyncAccessHandle`, available in workers) at the next offset. The `Meta.off` of every
frame is the offset of its bytes in that stream, so frames are contiguous and in order. The header (`ts_sec` u64,
`ts_nsec`, `orig_len`, `linktype`, `len` u32, little endian) makes the stream self-describing: a stored capture can be
indexed again without the original file (see "Stored captures"). The file is `oxishark-spool/capture-<uuid>.spool` in
the page's private OPFS; it is only readable by this origin and nothing is uploaded. The record headers cost 24 bytes
per classic pcap frame, 8 more than the original header, so the spool is a little larger than the capture for small frames.

**Index.** (Wasm memory only; it is rebuilt from the spool when a stored capture is reopened, summaries included.) `Meta` has 48 bytes per frame (it was 40 before the conversation fields of #31; 41.9 measured then, with the
growth slack of the vector). It has no protocol summary: the table cells are produced by dissecting the frame again,
exactly as in memory mode, so rows and filters are identical in both modes by construction (`browser.mjs` runs the same comparisons with `-Y` in both).
The fields that depend on the conversation (`tcp.stream`, relative `tcp.seq`/`tcp.ack`, `tcp.analysis.*`) cannot be
worked out by dissecting one frame again: the history of the whole flow is needed. They are computed once, as the frames
arrive (the same conversation table as the CLI, bounded the same way), and kept as an `Annotation` of 112 bytes for each
TCP frame (`Store::notes`, an index from `Meta`); dissecting the frame again applies it. The frame that completes an HTTP message (TCP reassembly) also keeps the
`tcp.reassembled.*` / `tcp.segment*` values and the message's `http.*` values in a box, so those frames cost more; the
frames before it keep a flag that hides their `http.*` fields. A capture of only TCP frames
so costs 160 bytes per frame in Wasm memory, 200 with the summary below, which is why `MAX_FRAMES` is now 8 388 608 (about 1.7 GB at most; the
limit was 16 777 216 when the index was 40 bytes per frame).
A filter is therefore still a full pass over the capture (re-dissecting every frame), not a lookup in the index; the
index only makes that pass possible without the frame bytes in memory.

**Per-frame summary (issue #94).** Next to its `Meta`, every frame has a 40-byte summary (`crates/oxishark-wasm/src/summary.rs`):
the protocol bits of `oxishark_filter::registry::PROTOCOLS`, `ip.src`/`ip.dst` (IPv6 pairs in a side table), ports, `tcp.flags`,
`tcp.len`, `tcp.stream`, `ip.proto`/`ipv6.nxt`, `ip.ttl`/`ipv6.hlim`, ICMP/ICMPv6 type and code, `arp.opcode`, the 18
`tcp.analysis.*` flags; `frame.len`, `frame.cap_len` and `frame.time_epoch` come from `Meta`. It is built from the frame's
final field list (dissection plus the conversation fields) while the capture is parsed or restored, so nothing extra is stored in
OPFS and nothing needs versioning. A filter is evaluated on it as follows:

- The values of the fields the filter reads are decoded from the summary into a small field list and the *reference tests* run on
  it (`Filter::matches_partial`, `crates/oxishark-filter/src/partial.rs`), with three-valued logic: a test on a field the summary
  does not cover (`dns.*`, `http.*`, `eth.*`, `tcp.seq`, ...) is unknown; `false and unknown` is false, `true or unknown` is true,
  `not`/`xor` of unknown is unknown. A definite answer is returned as it is; an unknown one means "dissect the frame and ask
  `Filter::matches`" (the optimized evaluator, equal to `matches_reference`; the summary path itself keeps running the reference tests). So `tcp.port == 443`, `ip.addr == 10.1.2.0/24 and udp`, `dns` need no dissection at all,
  and `udp and dns.qry.name contains "x"` dissects only the UDP frames.
- The summary is trusted only if it is exact: `Summary::build` decodes what it just stored and compares it with the original text of
  every covered field; a frame whose field repeats (an ICMP error quoting a packet), whose value or text does not fit (a TCP length
  above 65535, an unusual notation), or with two fields wanting the same slot gets no usable summary and is dissected, as before.
  In `corpus/` and the examples 92 % of the frames have a usable summary (the rest are the deliberately broken edge cases).
- In OPFS mode the worker asks `Session.scan_begin` (decides what it can), then reads the spool and dissects only the
  frames it is told are undecided (`plan_pending` / `scan_pending`), and takes the hits with `scan_take`; a step whose frames are all
  decided reads nothing from OPFS.
- `?summary=off` in the page's URL (and `measure.mjs --no-summary`) turns the summaries off for comparisons.

Checks that the answers are the reference's: a Rust test (`summaries_agree_with_the_reference_evaluator`) builds filters from every
registered field and protocol with values found in the data, plus random `and`/`or`/`xor`/`not` combinations, and runs them over
every committed capture (corpus, examples) and over random byte mutations of them (truncated and corrupt frames): every answer
the summary gives equals `matches_reference`, the protocol bits equal `protocol_present`, filters on covered fields are always
decided for a usable summary, and the staged scan equals full dissection. `check.mjs` runs the oracle's ~230 fixed expressions
(`tools/oracle/filters.py list`) through Wasm in memory and spooled mode with the summaries on and off, requires identical hits, and
compares a subset with `oxishark -Y`, which `make oracle` already compares with tshark (the Wasm path is thus tied to tshark through
the CLI and the reference evaluator).

**Reading back.** A scan step asks `Session.plan(start, count, 16 MiB)` for the byte range of the next run of frames
(contiguous, so one read), reads it from OPFS into a reused buffer and calls `Session.scan_bytes`. Steps stay about 25 ms,
the scan is cancelled between steps exactly as in memory mode. Rows for the table are fetched with
`Session.locate(indices)` (one read per visible row) and `Session.rows_bytes`.

**Stored captures (reopening without uploading, issue #34).** If you select "Keep a local copy of the capture for my next visit",
a picked capture stays in OPFS after the tab closes. This option defaults to off. Examples are never kept. The copy consists of two
files in `oxishark-spool/`: `capture-<id>.spool` (the spooled stream above) and `capture-<id>.json`, the manifest
(`format`, `oxishark` version, name, size and date of the picked file, frame count, spool size, reader warning, saved
and last-opened times), which the worker writes last: a spool without a manifest is an interrupted copy, not a capture.
The page lists the stored captures (`web/store.js`) with an "open" and a "forget" button each, and the open capture has
"close" (keeps the copy) and "forget this capture" (closes and deletes it).

- **Reopening** (`open-stored` in `worker.js`, `Session.restore` + `finish_restore`): the worker reads the spool in 4 MiB
  slices and Wasm indexes the records again (dissection and the conversation state as when the file was first parsed),
  so the result, rows and filters are identical to the first open (`check.mjs` compares every corpus file with the CLI
  after a spool/restore round trip; `browser.mjs` does the same through the page). Only the spool is stored, not the
  index: the index is derived data, so a new oxishark version (which may dissect differently) never reads a stale one
  and no index version needs migrating. The manifest's `format` (also `Session.spool_format()`) covers the stream layout;
  format 4 reads formats 1 and 2 (without per-frame precision) and format 3 (without packet options).
  As in format 3, two high length bits encode microseconds and nanoseconds or signal a precision byte.
  On timed records with options, that byte is 0x10 plus the decimal precision. A presence mask
  follows, then the selected little-endian values in bit order, from bit 0 through bit 3
  (flags and queue as u32, packet ID and drops as u64). An absent option differs from a recorded zero.
  Ethernet dissection uses the FCS length from the flags on initial indexing, later reads,
  statistics passes and restore. The spool retains all captured bytes, including any FCS.
  The sparse in-memory index adds two Wasm offsets and 5 to 25 encoded bytes per affected record
  before vector capacity overhead. Frames without options add no entries. Indexed filters can read
  these fields without fetching packet data. Old spools cannot recover discarded options.
  An unknown format is listed as incompatible and can only be forgotten. The spool size is checked against
  the manifest, and the frame count after indexing; a mismatch is reported with advice to forget and reopen the file.
- **Quota.** Before copying a file the worker compares its size with `navigator.storage.estimate()`; if there is too
  little room it evicts stored captures, least recently opened first, until the file fits (the open capture and any
  capture another tab holds are never touched); if it still does not fit it falls back to memory as before. A write
  refused with `QuotaExceededError` midway evicts every stored capture nobody has open and retries once before the
  memory fallback. A copy that cannot be kept (the manifest write fails) is used for this visit and removed on close,
  and the page says so. Picking the same file again (same name, size and modified time) replaces its stored copy.
  There is no expiry: a stored capture stays until it is forgotten or evicted. The browser may still clear the origin's
  storage on its own under pressure (best-effort storage; `navigator.storage.persist()` is not requested).
- **Cleanup of unfinished files.** The page-load purge and every new open remove files that are not part of a finished
  capture: a spool without a manifest, a manifest without a spool, unreadable manifests (left by a closed tab or a
  crash). Finished captures are kept. Anything another tab holds open is locked by the browser (it cannot be deleted),
  so a second tab never removes or forgets the first one's capture and cannot open it either: it reports "this capture
  is open in another tab". An unkept capture (an example, the box unticked, a failed manifest write) is deleted when it
  is closed or replaced; "forget" deletes the spool first and then the manifest, so a failed delete leaves a capture
  that is still complete.
- **Private windows.** Most browsers discard a private window's storage when it closes, so a stored capture does not
  survive there; the page works as before and the list is empty on the next visit.

**Fallback.** The memory mode is used, with the reason printed in the page, when `navigator.storage.getDirectory` or
`createSyncAccessHandle` is missing (a `file://` page has an opaque origin and no OPFS: that is the standalone-file case
of issue #62; some private modes and older Safari), when `navigator.storage.estimate()` says there is less free quota than
the file's size, or when a write fails with a quota error midway (the worker then parses again without OPFS). In
memory mode a file over `MAX_BYTES` is refused with a message that names the storage problem and recommends the CLI.
Neither storage mode needs network requests while opening or filtering a file.

**Private windows.** A private (incognito) window reports a large quota, but Chromium caps what a page may write there:
in headless Chromium's non-persistent context the first write past about 1 GiB fails with `QuotaExceededError`. The
fallback handles it (a capture under 3 GiB falls back to memory mode; a larger one is refused with that explanation).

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

Reopening a stored capture (issue #34), `node tools/wasm/measure.mjs file.pcap --reopen`, same files, 4 cores shared with
other jobs (these runs were noisier than the table above: the same scan took 25 - 56 s on `main` across runs, and a first
open of the 4 M file took 45 s on `main` and 50 s here, so the record headers cost nothing measurable):

| Frames | Open from the file (and save) | Reopen from the stored copy, after a page reload | Spool in OPFS | Index in Wasm | Scan `tcp.port == 443` after reopening |
|---|---|---|---|---|---|
| 4 M | 50.5 s | 26.9 s | 1.61 GiB (24 B per frame more than a pcap's 16: +32 MiB over `main`) | 192 MiB | 33.4 s (25.5 s before closing) |
| 8 M | 76.9 s | 50.2 s | 3.23 GiB | 384 MiB | 59.8 s (95.4 s before closing, busy machine) |

Reopening reads the spool (sequential, cached by the OS) and indexes it again, which is the dissection cost of a first open
without the file read and the write to disk; peak memory of all browser processes was 1.73 GiB (4 M) and 2.45 GiB (8 M).
Nothing has to be uploaded or picked again, and the rows and filters equal the first open's.

Per-frame summary (issue #94), `node tools/wasm/measure.mjs file.pcap [--no-summary]`, the same files, same shared 4-core machine (timings
vary by up to 2x between runs; each pair below was measured back to back):

| Filter | 4 M frames, summary off | 4 M, on | 8 M, off | 8 M, on |
|---|---|---|---|---|
| `tcp.port == 443` | 28.8 s | 4.9 s | 87.2 s | 9.2 s |
| `udp and ip.addr == 10.1.2.0/24` | 26.1 s | 6.5 s | 40.5 s | 12.8 s |
| `dns` | 27.7 s | 0.65 s | 52.8 s | 1.2 s |
| `tcp.flags.syn == 1 and ip.src == 10.1.2.3` | 25.2 s | 4.2 s | 41.8 s | 9.2 s |
| `tcp.len > 0 and dns.qry.name contains "example"` (needs dissection of most TCP frames) | 28.3 s | 19.5 s | 51.6 s | 45.4 s |

Hit counts are identical in both columns (601 547 / 0 / 250 986 / 0 / 0 at 4 M; 1 203 117 / 0 / 501 958 / 0 / 0 at 8 M). A filter that
the summary decides is limited by decoding it (about 1 - 1.5 us per frame: the decoded field list is evaluated by the reference tests),
no longer by dissection or the OPFS read. Costs:

- **Memory** (measured when the summary took 36 bytes and the note of a TCP frame 96; now 40 and 112): 36 bytes per frame for the summary (41.9 B/frame as allocated, with the growth slack of the vector and the IPv6 side
  table; 160 MiB at 4 M, 320 MiB at 8 M). The whole index as reported by `index_bytes()` is now 184.5 B/frame on this capture
  (48 B `Meta`, 36 B summary, 96 B conversation note per TCP frame, slack): 704 MiB at 4 M and 1408 MiB at 8 M (the earlier
  "48 B/frame" figure counted `Meta` only). Peak memory of all browser processes at 8 M was 2.8 GiB (2.45 GiB before).
- **Open and reopen:** building and verifying the summary costs about 2 us per frame natively (against about 4.5 us for the
  dissection itself), and more in Wasm; the first open of the 4 M file took 55 - 73 s here against 50 s without summaries, the
  8 M file 133 - 166 s against 77 s, and reopening a stored 4 M capture 45 s against 27 s (93 s against 50 s at 8 M). The filter
  speed-up pays for this after one or two filters on a large file; the verification could be made cheaper if open time matters more.
- `MAX_FRAMES` stays 8 388 608: at 8 M frames the index is 1.4 GiB, within the 4 GiB of Wasm memory.

Rows at the end of a 4 M or 8 M table (random access into the spool): 63 - 127 ms. In OPFS mode the whole browser
(page, worker, Wasm, GPU) stays near 1 GiB however large the capture, instead of growing with it; the cost is the
write to disk while parsing (about 1.2x to 2.3x the memory-mode open time here; raw `createSyncAccessHandle` writes
reached 150 - 190 MB/s in this container) and the same dissection cost per scan as before (the extra read is a
sequential read of the spool, which the OS caches). The 3 GiB file is the largest measured; the `MAX_BYTES` limit is
gone in OPFS mode because memory no longer depends on the file size. The remaining limits are the browser's storage quota
and `MAX_FRAMES = 8 388 608` (index and conversation fields about 1.7 GB for TCP frames, within the 4 GiB of Wasm memory with room for
the vectors' growth copies); the measurements here were made at 41.9 bytes of index per frame at 1, 4 and 8 M, before the
conversation fields were added (48 bytes, and 96 more for a TCP frame; not re-measured in a browser).

`tools/wasm/browser.mjs` additionally checks (in Chromium): the mode is `opfs` for every example, one spool file (at most
8 bytes per frame larger than the capture) and its manifest, the index at most 160 bytes per frame, filters and rows over
spooled data against `oxishark -Y`, the purge of unfinished files on page load, a second tab's capture left alone (it can
neither forget nor open it), reopening a stored capture after a page reload without the file (rows and filters against
`-Y`), the same file picked again replacing its copy, "forget", the unticked box and the examples leaving nothing behind,
eviction of the oldest stored capture under a small reported quota and after a refused write, both memory fallbacks (no `getDirectory`; `QuotaExceededError` from `write`) with the same filter
results, and a copy of `web/` stamped by `tools/wasm/stamp.py` (the deployment's `?v=<commit>` URLs) loading and spooling.

## Publishing on GitHub Pages

The workflow `.github/workflows/pages.yml` builds `web/` and deploys it via `actions/deploy-pages`
(on push to `main` and manually). **The repository owner must enable Pages once:
Settings -> Pages -> Source: GitHub Actions.** Without that, the `deploy` step fails; the other checks are unaffected.

## Inspect frame bytes

Select a row or focus the packet list and press Enter. Up and Down move between packets.
Drag the divider or focus it and use Up and Down to resize the inspector. Escape closes
the inspector and returns focus to the packet list. Enter reopens the selected frame.

Collapse **Details** or **Bytes** by selecting the pane heading. On a narrow screen
the headings switch between panes. Click an underlined
value to locate its bytes, or click a byte to find the smallest mapped field.
Field names still apply filters. Copy hex, printable ASCII or the combined
dump to the clipboard. Copied bytes can contain sensitive payload data.

The preview shows up to 4096 captured bytes of the current frame. It uses
eight bytes per line on narrow screens and sixteen otherwise. Fixed offsets
cover common Ethernet, VLAN-encapsulated IP, raw IPv4 and IPv6 headers and
directly carried TCP, UDP and ICMP headers. Repeated fields and unmapped
values have no highlight. No ranges are added to the capture index.
