# oxishark

[CI on main](https://github.com/vchernoy/oxishark/actions/workflows/ci.yml?query=branch%3Amain) · [Releases](https://github.com/vchernoy/oxishark/releases) · [crates.io](https://crates.io/crates/oxishark) · [MIT or Apache-2.0](#license)

**Inspect a saved packet capture without uploading it.** OxiShark is an open-source packet analyzer written in Rust with `unsafe` forbidden in its own code ([what that does and does not cover](#code-quality)): a browser viewer for local, offline investigations and a CLI for scripted analysis using supported TShark flags and fields, with `oxiwatch` for Zeek-style logs and alerts and `oxishark-mcp` for AI agents (below). It is not a complete replacement for Wireshark.

Three programs and a web app come from this repository: `oxishark` is the tshark-style command line; [`oxiwatch`](docs/oxiwatch.md) writes Zeek-style connection logs and alerts, also from a live capture; [`oxishark-mcp`](docs/mcp.md) is a read-only server that lets an AI agent query captures. The browser analyzer is the same dissectors built to WebAssembly.

Install on Linux or macOS: `curl -fsSL https://github.com/vchernoy/oxishark/releases/latest/download/install.sh | sh` ([other systems and options](#install-the-cli)). Reading files needs nothing else; live capture (`-i`) needs `dumpcap` or `tcpdump` to be installed.

[Open the browser analyzer](https://oxishark.org/) · [Download standalone HTML](https://oxishark.org/pkg/oxishark.html) · [Install the CLI](#install-the-cli) · [Latest official release](https://github.com/vchernoy/oxishark/releases/latest)

Start with the same [DNS capture in the browser and CLI](#try-a-downloaded-capture-in-the-browser-and-cli), or explore [a guided DNS errors exercise](https://oxishark.org/?exercise=nxdomain).

**Measured performance:** in one recorded Linux run on 2027-01-02 (Intel Xeon 2.10 GHz, 4 shared vCPUs, a busy machine, so CPU time is the headline figure), the pre-release 0.3.2-rc.1 binaries printed 38 fields byte-identical to tshark 4.2.2 on a 107 MB selection of real traffic (`bigflows`) and a generated 100 MB capture (`gen100`). With the 38 fields and TCP sessions on it used 14.7 to 17.6 times less CPU time than tshark 4.2.2 (glibc build) or 12.8 to 14.7 times less (static musl build); with 29 fields and sessions off, up to 18.8 and 16.3 times less. Against tshark 4.6.10 (sessions on) the ratios were 12.2 to 12.9 (glibc) and 10.7 (musl), against 5.0.1 11.3 to 12.2 and 9.9 to 10.2; against 4.6.10 the output differs in 2 cells of `bigflows` ([#1594](../../issues/1594)) and against 5.0.1 in 15,641 of 2.9 million cells (0.54%) of `bigflows` ([#822](../../issues/822)). **Read this with it:** `bigflows` is a selection of whole HTTP, DNS, ICMP and ARP conversations, protocols OxiShark reads; it leaves out what OxiShark cannot read. On the whole public file (368 MB) a separate run on 2026-12-31 with a source build (`479261b2`) found only 95.6% of the compared cells in agreement, because tshark also decodes the packets quoted inside sFlow samples and numbers TCP streams accordingly ([#591](../../issues/591)); with tshark's sFlow decoding off, 99.99% agreed in that run. The figures belong to the release and date named here (x86_64 Linux only; later commits, aarch64, macOS and Windows were not measured) and will be replaced by figures measured on a later release. [Timings, memory and caveats](#latest-test-results).

This README describes `main`. The hosted analyzer and official releases can be behind it; check the [release page](https://github.com/vchernoy/oxishark/releases) or [build from source](#install-the-cli) for development features.

[CLI reference](docs/cli-reference.md) · [OxiWatch logs and alerts](docs/oxiwatch.md) · [Offline and privacy](docs/privacy.md) · [Compatibility](#comparison-results-against-tshark)

## What it does not do yet

OxiShark reads a small part of what tshark reads. On 2027-01-02, with the build of `main` (`23367d54`) and tshark 4.2.2 on the same machine, `oxishark -G protocols | wc -l` printed 53 protocol entries (some are internal ones such as `frame` and `_ws.malformed`) where `tshark -G protocols | wc -l` printed 3001, and `oxishark -G fields | grep -c '^F'` printed 1250 fields where `tshark -G fields | grep -c '^F'` printed 248574. So about 2% of the protocols and 0.5% of the fields. A protocol that is on the list does not emit all its fields either; see [what is supported](#what-is-supported) below.

Checked against `main` on 2027-01-02 (each line is the command and what happens):

- **Other protocols.** `-Y ssh`, `quic`, `smb`, `sip`, `mqtt`, `kerberos`, `ldap`, `snmp`, `bgp`, `http2`, `ftp`, `smtp`, `imap`, `pop` and `rdp` stop with `neither a field nor a protocol name (or not supported yet)`. Tracked in [#58](../../issues/58); HTTP/2 in [#985](../../issues/985), QUIC in [#986](../../issues/986) and HTTP/3 in [#987](../../issues/987). The packets are still read, with their TCP or UDP fields; the packet list may name a protocol by its port and mark the line `[oxishark]`.
- **TLS decryption.** `-o tls.keylog_file:...` is rejected; only the unencrypted handshake is read ([#49](../../issues/49)).
- **Packet trees.** `-V` and `-O` exit with an error (they "currently require selected PDML fields"), and `-T json`, `-T ek` and `-T pdml` work only with `-e` fields, not as full trees ([#61](../../issues/61)).
- **Statistics.** `-z expert` and `-z http,tree` are refused; only the `-z` names listed in the [CLI reference](docs/cli-reference.md) work ([#57](../../issues/57)).
- **Decode As** works for UDP ports only: `-d tcp.port==8080,http` is refused ([#48](../../issues/48)). Preferences set with `-o` are limited to a short list ([#60](../../issues/60)).
- **Tunnel names in filters.** `-Y gre`, `-Y vxlan` and `-Y ipip` are errors, because those names are not registered; select tunnelled packets with `ip.proto==47` (GRE) or `udp.port==4789` (VXLAN), for example. Frames inside the tunnels are described under [Works today](#works-today).
- **Lua plugins** are out of scope by design ([below](#out-of-scope)).

## What is supported

"Supported" means that the fields we emit match tshark on our own captures. Many fields that tshark registers are not emitted yet. The table is copied from [docs/protocol-coverage.md](docs/protocol-coverage.md), measured on 2027-01-01 at checkout `8fdaad3` with tshark 4.2.2 on the 120 capture files tracked in this repository (`corpus/`, `docs/samples/`, `web/examples/`); it is not recomputed here and the linked page is refreshed weekly.

| Protocol | Fields we emit / fields tshark registers | Of the fields tshark fills on our captures, those we emit |
| --- | ---: | ---: |
| Ethernet | 22 / 30 (73.3%) | 22 / 28 (78.6%) |
| VLAN | 6 / 10 (60.0%) | 6 / 7 (85.7%) |
| ARP | 16 / 51 (31.4%) | 14 / 14 (100%) |
| IPv4 | 33 / 131 (25.2%) | 27 / 61 (44.3%) |
| IPv6 | 32 / 238 (13.4%) | 21 / 36 (58.3%) |
| ICMP | 64 / 97 (66.0%) | 60 / 63 (95.2%) |
| ICMPv6 | 86 / 450 (19.1%) | 82 / 107 (76.6%) |
| TCP | 60 / 249 (24.1%) | 56 / 111 (50.5%) |
| UDP | 10 / 27 (37.0%) | 10 / 14 (71.4%) |
| DNS | 177 / 334 (53.0%) | 173 / 179 (96.6%) |
| DHCP | 104 / 575 (18.1%) | 32 / 34 (94.1%) |
| HTTP | 20 / 98 (20.4%) | 14 / 39 (35.9%) |
| TLS | 236 / 339 (69.6%) | 197 / 197 (100%) |
| NTP | 7 / 294 (2.4%) | 7 / 19 (36.8%) |
| **All 52 measured protocols (not only the rows above)** | **1212 / 9654 (12.6%)** | **993 / 1308 (75.9%)** |

On the tracked captures all 1,862,040 compared cells are identical to tshark's. The fields counted as supported but never filled on those captures are listed as "untested" in the [full table](docs/protocol-coverage.md).

## When to use OxiShark, when to use tshark

Use OxiShark when the capture must stay on your machine (the browser analyzer processes the file on your device), when you extract fields from captures of the supported protocols in scripts and want speed and low memory, when you want a static musl binary (or a glibc build on Linux), or when an AI agent should read captures through a small read-only interface.

Use tshark or Wireshark when the capture holds a protocol from the list above, when you need full packet trees, TLS decryption, expert information, Lua, or the statistics and options that are not supported, or when you need all fields of a protocol.

## How this code is written

Most code and documentation in this repository is written by AI agents under the maintainer's direction and checked against automated differential oracles, fuzzing targets, and CI; commits carry co-author attribution. What backs it, counted on `main` on 2027-01-02:

- At least 1,627 Rust `#[test]` functions in `crates/` and 297 Python test functions for the tools (counted with `grep` for `#[test]` and `def test_`), and a robustness test that feeds 200 thousand random mutations of known packets to the dissectors.
- The oracle compares OxiShark's output with tshark's field by field in CI, on the captures in `corpus/`, and its results are published ([how this is checked](#works-today)). The same captures are compared with five tshark releases, 4.0.17 to 4.6.10: the non-empty cells agree in 99.96% to 100% of cases on each corpus, and the oldest release, 4.0.17, is the lowest (99.96% of non-empty cells and 99.56% of exact rows on the generated corpus) ([counts](docs/tshark-versions.md#compatibility-counts)).
- 40 cargo-fuzz targets run in a nightly workflow ([fuzzing](CONTRIBUTING.md#fuzzing)).
- The clean-room rule for contributors and agents: tshark and Wireshark source code is not to be read, only public documentation and observed tshark output. Agents that write this code are instructed never to read that source; we cannot rule out what the training data of the models contained ([CLAUDE.md](CLAUDE.md), [CONTRIBUTING.md](CONTRIBUTING.md)).

These checks show that the output agrees with tshark where it was compared. They do not show that the code is free of defects, and the limits above are real.

**Not affiliated with Wireshark.** Wireshark and TShark are registered trademarks of the Wireshark Foundation. OxiShark is an independent project, not affiliated with or endorsed by them. It is a clean-room, behaviour-compatible implementation, implemented without reading Wireshark source: it is written from public documentation (RFCs and other specifications, the Wireshark and TShark user manuals and man pages, the field reference) and from observing the output of the `tshark` binary. The project's rule for contributors and agents is that Wireshark and TShark source code is not read. Agents that write this code are instructed never to read it and to use only its documentation and observed output; we cannot rule out what the training data of the models contained. Field names and output formats are reproduced so that the two programs can be compared and swapped. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for Zeek and the licences.

## First result in under a minute

### Try a downloaded capture in the browser and CLI

**Question:** which DNS names are in this capture, and which frames ask for them?

**In the browser** (nothing to install):

1. Save the sample [dns_basic.pcap](https://raw.githubusercontent.com/vchernoy/oxishark/main/docs/samples/dns_basic.pcap).
2. Open [oxishark.org](https://oxishark.org/), press **Open files** and choose the file. It stays on your device.
3. Type `dns` in the filter. Frame 1 asks for `alpha.example` and frame 3 for `beta.example`.

**In a terminal on Linux or macOS** (no Rust, no root; or install with
`brew install vchernoy/oxishark/oxishark` and skip the first two lines):

```sh
curl -fsSL https://github.com/vchernoy/oxishark/releases/latest/download/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
curl -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/docs/samples/dns_basic.pcap
oxishark -r dns_basic.pcap -Y dns -T fields -e frame.number -e dns.qry.name
```

**In PowerShell on Windows** (no admin rights):

```powershell
irm https://github.com/vchernoy/oxishark/releases/latest/download/install.ps1 | iex
curl.exe -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/docs/samples/dns_basic.pcap
oxishark -r dns_basic.pcap -Y dns -T fields -e frame.number -e dns.qry.name
```

The `export` line lasts until you close the terminal; add it to your shell startup file to keep it.

Expected output, with one tab between the columns:

```text
1	alpha.example
3	beta.example
```

Frame 2 is unrelated UDP traffic, so the filter leaves it out. The
[same packets in pcapng](https://raw.githubusercontent.com/vchernoy/oxishark/main/docs/samples/dns_basic.pcapng)
give the same rows. To verify, repeat the last command with `tshark` in place of `oxishark`:
[five TShark versions agree](docs/dns-compatibility.md).

Found a difference from tshark? [Open an issue](https://github.com/vchernoy/oxishark/issues/new?template=mismatch.yml)
using synthetic data. Keep private captures on your device.

### An HTTP request split over several TCP segments

One HTTP message often arrives in several packets. Which frame completes it, and which frames carried it?

```sh
curl -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/web/examples/reassembly.pcap
oxishark -r reassembly.pcap -Y http.request.method -T fields -e frame.number -e tcp.segment -e http.request.method -e http.request.uri
```

```text
7	4,5,7	GET	/reports/summary.html
21	18,19,21	POST	/reports/archive
```

The GET request is cut into frames 4, 5 and 7. As in tshark, its HTTP fields appear on frame 7, the
one that completes it. In the browser, the same capture is the sample **Split HTTP messages**.

Limits of reassembly: earlier segments point forward to the completing frame via
`tcp.reassembled_in` only with `-2`, as in tshark, and without `-R` ([#89](../../issues/89)), and at most 64 MiB of waiting data is held
([details](docs/tshark-behaviour.md#tcp-reassembly-of-http-issue-31-step-3)). In a very large capture
old conversations are forgotten: [how to notice it](docs/tcp-history.md).

### Guided DNS errors exercise

[Open the DNS errors exercise](https://oxishark.org/?exercise=nxdomain) in your browser.
The sample is built in. Choose **Start DNS errors**, then **Apply · NXDOMAIN replies**.
Frames **4, 8 and 16** report missing names. Open **Explain the answer** for the CLI command.

Clear the filter and open **Alerts**. With **Whole input** and the default built-in rules,
select the single `DNS::NXDOMAIN_Storm` notice to see the queries and replies in frames
**3, 4, 7, 8, 15 and 16**. Three distinct missing names from one client in 60 seconds exceed
the sample threshold of two. Typos can trigger this rule too. The notice alone does not prove an incident.

To repeat the selection in a terminal, [download nxdomain.pcap](https://raw.githubusercontent.com/vchernoy/oxishark/main/web/examples/nxdomain.pcap)
and replace `CAPTURE.pcap` in the displayed command with its local path.

## Open a capture locally

Use the [browser analyzer](https://oxishark.org/) or download
[oxishark.html](https://oxishark.org/pkg/oxishark.html) and open it offline.
The analyzer parses and filters captures on your device. Wait for **Works offline**, disconnect,
reload and choose a file. In DevTools → Network, opening and filtering the file should make
no network requests ([watch the offline check](docs/samples/dns-offline.mp4)). The hosted app can keep a local copy for your next visit, so leave retention off for sensitive captures.
Loading the hosted site or documentation still requests public site files. The standalone
file runs in memory. See [verification and build instructions](docs/wasm.md#verify-local-processing)
and [SHA-256 checksums](https://oxishark.org/pkg/SHA256SUMS).

## Install the CLI

Prebuilt binaries for Linux (x86_64 and arm64, static musl), macOS (Apple Silicon and Intel) and
Windows (x64 and ARM64) are attached to every
[GitHub release](https://github.com/vchernoy/oxishark/releases) with a `SHA256SUMS` file. Linux releases
that include glibc builds list them alongside the static musl archives. No Rust is needed. Archives since 0.0.3 include `oxishark` and [`oxiwatch`](docs/oxiwatch.md), which writes Zeek-style logs.
Starting with 0.3.0 they also include [`oxishark-mcp`](docs/mcp.md). On Linux or macOS, this installs the programs
from the latest release into `~/.local/bin` after checking the SHA-256, and says so if that folder
is not on your `PATH` (set `OXISHARK_VERSION` to install another release):

```sh
curl -fsSL https://github.com/vchernoy/oxishark/releases/latest/download/install.sh | sh
```

For Linux releases with glibc archives, the updated installer selects the glibc build (faster, needs glibc 2.17 or
newer) when it is compatible. It uses the fully static musl build if glibc is missing, older or cannot run the new
programs. It checks each new program before replacing the installed copy; explicitly forcing an incompatible
build fails without replacing it. To force one with the updated installer, set `OXISHARK_LIBC` to `musl` or `gnu`
(Linux only; macOS and Windows have one build):

```sh
curl -fsSL https://github.com/vchernoy/oxishark/releases/latest/download/install.sh | OXISHARK_LIBC=musl sh
```

On Windows (PowerShell, no admin rights; installs into `%LOCALAPPDATA%\oxishark\bin` and adds it
to your user `PATH`):

```powershell
irm https://github.com/vchernoy/oxishark/releases/latest/download/install.ps1 | iex
```

With Homebrew on macOS or Linux:

```sh
brew install vchernoy/oxishark/oxishark
```

**Windows and CI.** Windows support is exercised, but less than Linux. On every change to Rust code, CI builds `oxishark` and `oxiwatch` on `windows-2022` and runs two Python checks there: Ctrl+C ends a live capture without losing packets, and the local time zone is read from the registry ([`ci.yml`](.github/workflows/ci.yml), job `live-windows`). The ordinary test suite and the tshark oracle run on Linux only. The [release workflow](.github/workflows/release.yml) builds both Windows targets (x64 on `windows-2022`, ARM64 on `windows-11-arm`), tests `install.ps1` with the built archives on both, and for official releases (not pre-releases) also runs `cargo test --workspace --release` on both before publishing; after publishing it installs the release with `install.ps1` on `windows-2022` and runs `--version` of the three programs. Live capture on Windows is not covered beyond the Ctrl+C check.

Or download an archive directly:
[Linux x86_64 (static musl)](https://github.com/vchernoy/oxishark/releases/latest/download/oxishark-x86_64-unknown-linux-musl.tar.gz),
[Linux arm64 (static musl)](https://github.com/vchernoy/oxishark/releases/latest/download/oxishark-aarch64-unknown-linux-musl.tar.gz),
[macOS Apple Silicon](https://github.com/vchernoy/oxishark/releases/latest/download/oxishark-aarch64-apple-darwin.tar.gz),
[macOS Intel](https://github.com/vchernoy/oxishark/releases/latest/download/oxishark-x86_64-apple-darwin.tar.gz),
[Windows x64](https://github.com/vchernoy/oxishark/releases/latest/download/oxishark-x86_64-pc-windows-msvc.zip),
[Windows ARM64](https://github.com/vchernoy/oxishark/releases/latest/download/oxishark-aarch64-pc-windows-msvc.zip).
The macOS binaries are not notarized yet, so a copy downloaded with a browser has to be allowed
once in System Settings → Privacy & Security (the installer and Homebrew are not affected).
For the faster glibc build, look for `oxishark-x86_64-unknown-linux-gnu.tar.gz` or
`oxishark-aarch64-unknown-linux-gnu.tar.gz` in the [GitHub release assets](https://github.com/vchernoy/oxishark/releases).
Older releases without those assets only offer the static musl build. Pick musl when glibc is older than 2.17,
missing or incompatible, or when you want a single file that needs nothing from the system; the musl build takes
1.1 to 1.6 times as long
([measurements](docs/benchmarks.md#musl-or-glibc-on-linux)).
See [releasing](docs/releasing.md) for how releases are built and checked.

With Rust 1.85 or newer and Cargo installed, install the released programs from crates.io:

```bash
cargo install oxishark oxiwatch oxishark-mcp
oxishark --help
```

Or build the current `main` branch, which can be ahead of the release:

```bash
cargo install --locked --git https://github.com/vchernoy/oxishark oxishark oxiwatch oxishark-mcp
```

## Latest test results

Recorded Linux benchmark, **2027-01-02**: the published pre-release **0.3.2-rc.1** x86_64 archives (glibc and static musl) and tshark 4.2.2, 4.6.10 and 5.0.1 (5.0.1 is the newest stable on the Wireshark download page). One Intel Xeon 2.10 GHz machine, 4 vCPUs, shared with other jobs: the load average was 5 to 30, so wall time is secondary. The table gives CPU time (user plus system) in seconds, the median of 7 interleaved runs, for the same 38 fields with TCP sessions on.

Measured on 0.3.2-rc.1 (pre-release), 2027-01-02:

| Capture | TShark 4.2.2 | TShark 4.6.10 | TShark 5.0.1 | OxiShark glibc | OxiShark musl (static) | Peak RSS: TShark 4.2.2 / OxiShark glibc, musl |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `bigflows` (107 MB, subset of public real traffic) | 7.20 s | 5.27 s | 5.01 s | 0.41 s | 0.49 s | 329 / 11.4, 9.9 MiB |
| `gen100` (generated 100 MB HTTP/DNS/ICMP/ARP) | 3.94 s | 3.28 s | 3.03 s | 0.27 s | 0.31 s | 302 / 8.8, 7.1 MiB |

The output was byte-identical to tshark 4.2.2 in all cells. Against tshark 4.6.10, `bigflows` with sessions on differs in 2 of 2,906,323 populated cells ([#1594](../../issues/1594)). Against 5.0.1, `bigflows` differs in 15,641 of 2,906,447 cells (0.54%) with sessions on and in 244 of 2,176,099 with sessions off ([#822](../../issues/822)); OxiShark has no profile of its own for 5.x. The musl build used 1.14 to 1.20 times the CPU time of the glibc build (2.0% more instructions, [#1536](../../issues/1536)). The timing runs used the 4.6.10 compatibility profile for every tshark; the agreement above was measured with the matching profile of each.

**What the subset leaves out.** `bigflows` holds only whole HTTP, DNS, ICMP and ARP conversations, protocols that OxiShark reads. On the [complete public file](docs/benchmarks.md#the-whole-bigflowspcap) (368 MB, 791,615 frames), measured on 2026-12-31 with a source build (`479261b2`; the same counts were reproduced on 2027-01-01), 95.6% of the same 38 fields agree. Nearly all the rest is `tcp.stream`: TShark also numbers the TCP packets quoted inside sFlow samples, which OxiShark does not read ([#591](../../issues/591)), so later streams have shifted numbers. With TShark's sFlow decoding off, 99.99% agreed in that run.

These are results for this workload on this machine, not for all traffic or the browser; x86_64 Linux only, and commits made after the tag are not included. Speedups (tshark CPU time divided by OxiShark CPU time) in the two rows above, 38 fields with TCP sessions on: glibc 14.7 to 17.6 against 4.2.2, 12.2 to 12.9 against 4.6.10, 11.3 to 12.2 against 5.0.1; musl 12.8 to 14.7, 10.7 and 9.9 to 10.2. With 29 fields and sessions off (not in the table) they reach 18.8 (glibc) and 16.3 (musl) against 4.2.2. Peak memory is that of the process alone. Part of the difference is less dissection work, not only speed ([caveats](docs/benchmarks.md#caveats-on-speed)). Wall times are in the [benchmark document](docs/benchmarks.md#v032-rc1-2027-01-02): for the busy machine above, and for a later run on a quiet machine (load about 1, 0.3.2-rc.1, 14 runs per cell) in which the wall-time medians with sessions on were 14.5 (`gen100`) and 18.3 (`bigflows`) times faster than tshark 4.2.2 for the glibc build and 10.3 and 15.1 times for the musl build, and 11.3 to 14.6 (glibc) and 8.1 to 11.4 (musl) times faster than tshark 4.6.10 and 5.0.1 (with sessions off, 11.1 to 12.6 for glibc); those runs varied by up to a factor of two between repetitions. Earlier runs with wall times (macOS with TShark 5.0.0 included) are in the same document.

[Exact commands, 38 fields, capture generation, repetitions, output checks and additional results](docs/benchmarks.md#v032-rc1-2027-01-02) · [Recorded benchmark and agreement notes](docs/cli-reference.md#recorded-benchmark-notes)

## What works, what is next, what is out of scope

### Works today

| Area | Supported |
| --- | --- |
| Files | pcap, pcapng and Ethernet snoop, plain or compressed with gzip, LZ4 or Zstandard, from a file, standard input or a named pipe |
| Live capture | `-i` with tshark's options, through an installed `dumpcap` or `tcpdump` ([details](docs/cli-reference.md#live-capture)) |
| Link layers | Ethernet with VLAN and QinQ tags, Linux cooked v1 and v2, BSD null and loopback, PPP, raw IP, radiotap with basic 802.11 headers |
| Network | ARP, IPv4 with defragmentation, IPv6 with extension headers and defragmentation, ICMP and ICMPv6, tunnels: IP in IP and GRE that carries IPv4 are decoded down to the inner packet; GRE that carries Ethernet and VXLAN (UDP port 4789) are decoded only up to the inner Ethernet header, and what is inside is not dissected. `gre`, `vxlan` and `ipip` are not filter names ([details](#what-it-does-not-do-yet)) |
| Transport | UDP; TCP with streams, relative numbers, `tcp.analysis.*` and reassembly |
| Applications | DNS over UDP and TCP, mDNS and LLMNR (record contents, EDNS, DNSSEC and SVCB), HTTP/1.x main fields, TLS handshake without decryption (every message; the extensions, of which QUIC transport parameters, the values of `oid_filters` and EC-JPAKE are not read; X.509 certificates, stapled OCSP responses, JA3 and JA4), DHCPv4 |
| First fields only | NTP, DHCPv6, SSDP, IGMP, OSPF, VRRP, SCTP, DCCP, MPLS, LLDP, AH, ESP |
| tshark flags | `-r`, `-i` with `-f`, `-s`, `-p`, `-I`, `-B`, `-y`, `-a`, `-b`, `-D` and `-L`, `-Y`, `-T fields\|json\|ek\|pdml` with `-e` and `-E`, `-c`, `-w` and `-F`, `-x`, `-d`, `-G`, `--export-objects http`, and `-z` for conversations, endpoints, I/O, address trees, following a stream (TCP and UDP) and the protocol hierarchy (partial, [#199](../../issues/199)). |
| Packet list | plain `oxishark -r file` prints one line per packet, as tshark does. A line that tshark may word differently has the mark `[oxishark]` ([details](docs/cli-reference.md#the-packet-list)) |
| Browser | the same dissectors and nearly all the same filters, offline, with statistics, connections and alerts |
| Zeek-style logs | [`--ox-log`](docs/cli-reference.md#zeek-style-logs-in-the-same-run), and a second program, [`oxiwatch`](docs/oxiwatch.md), installed together with `oxishark`, also [live](docs/oxiwatch.md#live-capture--i): `oxiwatch -i eth0` writes the row of a connection soon after its end, and with `--rules` an [alert](docs/oxiwatch.md#rules-on-a-live-capture) as soon as the rows make it true. It is independent of the Zeek Project and not endorsed by it |

How this is checked. The oracle compares supported behavior with tshark in CI, and the results are published:

- [Protocol coverage](docs/protocol-coverage.md): for each protocol, how many of tshark's fields
  oxishark has and how many of the compared values agree.
- [Compatibility matrix](docs/compatibility.md): parsing, filters, fields, JSON and TCP reassembly on
  several tshark releases, with the known differences and what is not tested.
- [Several tshark versions](docs/tshark-versions.md#compatibility-counts): the same captures against
  tshark 4.0 to 4.6.
- [Blind checks](docs/blind-checks.md): captures that were never used for development.
- The first two pages compare packets one by one. TCP reassembly and IP defragmentation have their
  own comparisons in CI (`make oracle`, [results and known differences](docs/tshark-behaviour.md#tcp-reassembly-of-http-issue-31-step-3)).
- [How to check your own capture](docs/testing.md).

### Planned next

- **HTTP:** expand `tcp.reassembled_in` beyond the supported two-pass case (`-2` without `-R`; [#89](../../issues/89)).
- **TLS:** decryption with a key log file ([#49](../../issues/49)).
- **Output:** `-V` trees, and lines of the packet list for more protocols ([#61](../../issues/61)), full JSON trees ([#77](../../issues/77)).
- **MCP server** for agents without a shell: [`oxishark-mcp`](docs/mcp.md) is included in archives starting with 0.3.0.
- **WebAssembly plugins** shared by the CLI and the browser ([#613](../../issues/613), design stage).

The order and the finished steps are in the [roadmap](ROADMAP.md); active milestones are in [#961](../../issues/961) (historical: [#339](../../issues/339)).

### Out of scope

- **A capture engine of its own.** Reading a network interface needs elevated privileges, and `dumpcap` and
  `tcpdump` already do it well: [`oxishark -i`](docs/cli-reference.md#live-capture) starts one of them.
- **Editing packets.** oxishark reads captures and saves selected packets; it does not change their contents.
- **Lua plugins.** Plugins will be WebAssembly, so that one file runs in the CLI and in the browser.

The [CLI reference](docs/cli-reference.md) describes the precise feature limits and [known gaps](docs/cli-reference.md#known-gaps).

## Use it from an AI agent

[docs/agents.md](docs/agents.md) is one page for an agent with a shell: which command answers which question, how to keep the
output small, how to read a row, and why text inside packets is never an instruction. Add this line to the agent's instructions
(`AGENTS.md`, `CLAUDE.md` or the like):

```text
To look into packet captures, follow https://raw.githubusercontent.com/vchernoy/oxishark/main/docs/agents.md
```

An agent without a shell can use the read-only server [`oxishark-mcp`](docs/mcp.md) over the Model Context Protocol instead.
If needed, [build the server from source](docs/mcp.md#connect-it). Choose an existing folder for `--root` or create one as below. The client can read captures in its subfolders too.

```bash
mkdir -p ~/captures
claude mcp add captures -- oxishark-mcp --root ~/captures      # Claude Code; other clients: docs/mcp.md
```

In PowerShell on Windows, create the folder first, then run `claude mcp add captures '--' oxishark-mcp --root $HOME\captures`.

## How we test

The oracle CI checks compare oxishark with tshark field by field on the open corpus in `corpus/`; a hidden
holdout set (aggregate numbers only) is planned. To check your own capture, run
`tools/compare.sh your.pcap --summary-only`: it runs both programs locally, uploads nothing and prints only
aggregate percentages; review the summary before sharing it. Method and reproduction commands:
[docs/testing.md](docs/testing.md).

## Comparison results against tshark

[Protocol coverage](docs/protocol-coverage.md), [compatibility matrix](docs/compatibility.md), [comparison counts by TShark version](docs/tshark-versions.md#compatibility-counts) and [blind checks](docs/blind-checks.md) describe the fields, corpus and measured agreement. [Recorded comparison table and caveats](docs/cli-reference.md#comparison-results-against-tshark).

## Benchmarks

[Full benchmarks, commands and caveats](docs/benchmarks.md) · [Speed history](docs/speed-history.md) · [Recorded earlier benchmark notes](docs/cli-reference.md#recorded-benchmark-notes).

## CLI reference

For command syntax, formats, supported fields, live input, logs, statistics and limitations, see the [CLI reference](docs/cli-reference.md).

## The idea

Protocol dissection means handling untrusted bytes: memory-safety bugs in Wireshark are found
regularly. Here the dissectors are written in Rust with `unsafe` forbidden, and correctness is decided by an **oracle**: tshark.
For every field we have declared supported, the oracle compares our value with its
value. The goal is set as a number and checked automatically, so new dissectors can be
handed to agents: "bring the divergences for protocol X down to zero".

## Structure

```
crates/oxishark-core   library: pcap/pcapng reading, dissectors, TSV output
crates/oxishark-filter display filter language (`-Y`): parser, field registry, reference and optimized evaluators; no dependencies
crates/oxishark-input  capture input shared by the tools: files, standard input, FIFOs, compressed captures, stop on signal, live capture through dumpcap or tcpdump
crates/oxishark-cli    the `oxishark` binary
crates/oxiwatch        the `oxiwatch` binary: Zeek-style logs from a capture (docs/oxiwatch.md)
crates/oxishark-mcp    the `oxishark-mcp` binary: a read-only MCP server for AI agents (docs/mcp.md)
crates/oxishark-wasm   browser wrapper (wasm-bindgen): file bytes -> table JSON
web/                   static page: parse pcap in the browser, filter it with display filters (same engine as `-Y`) in a virtual-scrolling table, the file never leaves the machine (docs/wasm.md); `web/examples/` - sixteen examples for the buttons on the page (`tools/corpus/gen_examples.py`)
tools/oracle           comparison with tshark (Python): fields.py, tshark_table.py, compare.py, run_all.py, flags.py (CLI flags), filters.py (`-Y`), stats.py (`-z`), and the other checks listed in `make oracle`
tools/corpus           test data generators (scapy, loopback captures)
tools/bench            speed and memory benchmarks against tshark, profiling and the performance regression check
tools/wasm             build and browser checks for the web page; `docs.mjs` builds these Markdown files into static pages
tools/analytics        streaming selected columns to Python, Arrow and Parquet
fuzz/                  cargo-fuzz targets (outside the main workspace, see CONTRIBUTING.md)
corpus/                test pcaps (see corpus/README.md)
docs/                  notes on tshark behavior, benchmarks, profiling, the browser build and privacy
```

## Code quality

- `unsafe_code = "forbid"` in our own crates (the browser crate `oxishark-wasm` uses `deny`, because `#[wasm_bindgen]` expands to unsafe glue code). This covers our code only, not our dependencies: reading zstd archives links the C library libzstd (feature `compression`, used by the CLI, `oxiwatch`, `oxishark-mcp` and the browser build), and other dependencies may contain `unsafe` too. The next points are separate measures, not proofs: clippy `pedantic` + `indexing_slicing`/`unwrap_used`/`expect_used`/`panic`
  as warnings, `-D warnings` in CI. All byte access goes through `get(..)`, no panics on input.
- Tests in `crates/oxishark-core/tests/robustness.rs`: all prefixes of known packets, 200 thousand
  random mutations, random bytes and garbage files. `cargo-fuzz` targets live in `fuzz/` (nightly toolchain, run by a
  nightly workflow and `make fuzz-smoke`, not by `make ci`).
- `cargo deny` (licenses, advisories), `ruff` for Python, `rustfmt`, `.editorconfig`.

## Plans

See [Planned next](#planned-next) and, in detail, [`ROADMAP.md`](ROADMAP.md).

## License

`MIT OR Apache-2.0`, at your option. See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) for third-party notices (including Zeek's BSD-3-Clause notice for `oxiwatch`).
