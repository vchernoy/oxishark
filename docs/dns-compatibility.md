# DNS quick-start compatibility

The CLI at [df6998c](https://github.com/vchernoy/oxishark/commit/df6998ca5460a87558d05031011e377203264efb)
returned the two published DNS names and excluded the unrelated packet
in both [PCAP](samples/dns_basic.pcap) and [pcapng](samples/dns_basic.pcapng).
These are development results for [milestone 1](https://github.com/vchernoy/oxishark/issues/339).
Release-candidate verification remains open.

Each cell counts successful comparisons over both files. Every row used
the full TShark version as `OXISHARK_COMPAT` and UTC. The two formats
contain the same three Ethernet frames.

| TShark | All packets | Three filters | JSON | EK | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4.0.17 | 2/2 | 6/6 | 2/2 | 2/2 | 12/12 |
| 4.2.2  | 2/2 | 6/6 | 2/2 | 2/2 | 12/12 |
| 4.2.6  | 2/2 | 6/6 | 2/2 | 2/2 | 12/12 |
| 4.4.19 | 2/2 | 6/6 | 2/2 | 2/2 | 12/12 |
| 4.6.10 | 2/2 | 6/6 | 2/2 | 2/2 | 12/12 |

## What passed

- The unfiltered TSV checks `frame.number`, `frame.len`, `eth.type`,
  `ip.src`, `ipv6.src`, `udp.srcport`, `udp.dstport`, `dns.qry.name`
  and `dns.qry.type` against fixed rows from both programs. Frame lengths
  are 73, 60 and 92 bytes. All three use source port 55555.
- With `-T fields -e frame.number -e dns.qry.name`, the filter `dns`
  returns frames 1 and 3 with `alpha.example` and `beta.example`.
  The filter `not dns` selects only frame 2 (UDP destination 60001)
  with an empty name. The filter `ipv6 && dns.qry.type == 28` selects
  only frame 3, the AAAA question.
- With `-Y dns` and the same two fields, JSON and EK output match
  TShark byte for byte. The test also parses the JSON array or EK lines
  and verifies the frame numbers and names as arrays of strings.

## The DNS header of frame 1

The layout follows [RFC 6895](https://www.rfc-editor.org/rfc/rfc6895#section-2). Each field has its name
for `-e` and the value printed for this query (TShark 4.0.17 prints 0 and 1 for False and True). Four
flags are printed for responses only.

![DNS header of frame 1, 12 bytes from offset 42: dns.id 0x04d2, flags with only RD set, one question, no answer, authority or additional records](images/dns-header.svg)

## Repeat the checks

Use a checkout containing the [comparison script](../tools/oracle/first_dns.py).
To reproduce the table, point `OXISHARK` to the binary built at the revision
above. Otherwise the script checks the current release-mode build.
Put each reference `tshark` on PATH in turn. The script detects its version
and regenerates both fixtures in memory to verify their bytes.

```sh
cargo build --release -p oxishark
tshark --version
python3 tools/oracle/first_dns.py
```

## Check the packaged Linux binary

On Linux with Docker, after the release-mode build, run
`python3 tools/oracle/package_cli.py --linux-container`. The
[CLI packages workflow](../.github/workflows/packages.yml) runs the same
check on Ubuntu. It verifies the ZIP checksum and compares the unpacked
binary on the build host and in a stock Ubuntu 24.04 container pinned by
image digest. The image pull needs network access. The test containers
run offline with a read-only filesystem and only the unpacked package
mounted. The test checks that Cargo, rustc and rustup are absent from
the default image PATH, then checks the version and both queries.

The macOS and Windows jobs run the unpacked executable with a restricted
PATH on the build hosts. Testing those packages on clean systems remains
open.

## Limits

These samples contain one DNS question per query. They do not test
repeated fields, truncated payloads or full JSON trees. See
[#77](https://github.com/vchernoy/oxishark/issues/77) for JSON differences
and the [corpus comparison](tshark-versions.md) for broader field coverage.
There is no TCP or TLS traffic in these samples. Reassembly remains
unverified here, including [pipelining](https://github.com/vchernoy/oxishark/issues/86)
and [loss and reordering](https://github.com/vchernoy/oxishark/issues/87).
See [release readiness](https://github.com/vchernoy/oxishark/issues/330).
TLS SNI and ALPN are pending.
