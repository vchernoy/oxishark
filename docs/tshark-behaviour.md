# tshark 4.2.2 and 4.6.x behavior found during cross-checking

## Version policy

oxishark copies the **released** tshark, not a future one. Differences between releases are captured by the
`Compat` profile (`crates/oxishark-core/src/dissect.rs`): `V40` imitates 4.0.x, `V42` 4.2.x (4.2.2 locally), `V44` 4.4.x (4.4.19, Debian 13), `V46Early` (4.6.0-4.6.9, in
Ubuntu 26.04 and therefore 4.6.4 in CI) and `V46` (4.6.10 and newer, the default). The CLI reads the profile from the variable
`OXISHARK_COMPAT` (`4.0`, `4.2`, `4.4.19`, `4.6.4`, `4.6.10`; a bare `4.6` means the newest), and the oracle sets it itself from the full version string of
`tshark -v`. `V44` is a mix, measured rule by rule with 4.4.19. It dissects like 4.2 for TCP shorter than 16 bytes, an error inside an error and
TCP option 21; like 4.6 for `ip.dst` with truncated options and a DNS record running past the capture; and it has its own set of
UDP ports (853, 3702, 5678, 8472, 30511). Its command line is that of 4.6 (`field#N`, blanks and empty names in `-e`, escaping in
`-T fields`), but a truncated capture still exits with 2, not 14.
The boundaries are known only at the versions that were run (4.0.17, 4.2.2, 4.2.6, 4.4.19, 4.6.x); `Compat::parse` maps 4.3 to 4.5 to `V44`.
`V46Early` differs from `V46` in exactly three rules: an error inside an error, TCP option 21 and a note over TCP option bytes
that are not there (4.6.10 changed all three, see below). So the thresholds in `make oracle` are the same for both versions: on each,
oxishark is compared with the tshark it imitates. The default version is 4.6, because 4.6 is what CI and
current distributions have. Each version difference is recorded below with a **[4.2]** / **[4.6]** mark;
a rule without a mark is the same on both. 4.2.2, 4.6.4 and 4.6.10 were checked against the oracle.

The classes of divergence that turned up, and what was done about them:

| Class | Resolution |
|---|---|
| Our bug (UDP length < 8, `ip.dst` with source routing, IPv6 fragment, DNS heuristic, DNS labels, TCP bogus header length, TCP options) | fixed, with a test in `crates/oxishark-core/tests/tshark_rules.rs` and frames in the corpus (`tools/corpus/gen_edge.py`) |
| Version difference (TCP 14-15 bytes, error inside an error, `ip.dst` parsing with truncated options, TCP option 21, DNS ports 853 and others, CLI flags) | the `Compat` profile, a rule below with a version mark |
| Looks like a tshark defect, still present in 4.6.10 | drafts in `docs/upstream/` (nothing has been sent anywhere) |
| A tshark defect already fixed in master | listed in `docs/upstream/README.md`, we copy the released behavior |


Rules found by cross-checking (all in `crates/oxishark-core/src/dissect.rs` with comments):
- A frame shorter than 14 bytes: no `eth.*`. IP version not 4: only `ip.version`. An IPv6 frame also gives `ip.version=6`.
- `ip.flags` and `ip.frag_offset` are one 16-bit word: both bytes are needed.
- `ip.len` larger than the frame: tshark trusts it only within the frame length; with MF, `tcp.len` is not computed.
- TCP: **[4.2]** shorter than 16 bytes gives only the ports (the window, bytes 14-16, is read before seq/ack), **[4.6]** from 14 bytes there are already seq/ack/`tcp.hdr_len`/flags. After that, fields are produced as bytes become available.
- TCP flag string and checksum status (observed on 4.0.17 to 4.6.10, `-T fields -e tcp.flags.str -e tcp.checksum.status`): `tcp.flags.str` has one place per flag bit, twelve in all (`RRRACEUAPRSF`: three reserved bits, AE, CWR, ECE, URG, ACK, PSH, RST, SYN, FIN), a letter where the bit is set and U+00B7 where not, e.g. `·······AP···`; it exists wherever `tcp.flags` does. `tcp.flags.res` is true when any of the three reserved bits (0xe00) is set, `tcp.flags.ae` is bit 0x100. `tcp.checksum.status` is 2 (Unverified) in every frame that has `tcp.checksum`, as long as checksum checking is off (the default). In accurate ECN (the rule under "Accurate ECN" below) the three places of AE, CWR and ECE show the counter between dashes, `···-5-·A····`, `tcp.flags.ace` (an 8-bit number) exists, and `tcp.flags.ae`, `.cwr` and `.ece` do not (all versions; `corpus/synthetic/tcp_accecn.pcap`). `-2` shows the same. With a read filter (`-2 -R`) tshark remembers from the first pass which packets count; here only the packets that the filter keeps decide. Not yet the same as tshark: the rule for when a conversation counts differs in some cases (a flood of SYN and RST frames with all three bits set: 4.0 counts more often, 4.4 and later once in 5,334 frames of the edge capture), see the issue named in the pull request.
- ARP: addresses only for a full packet; `hw_mac` when htype=1, `proto_ipv4` when ptype=0x0800.
- IPv6 address: `::a.b.c.d` only for 6 zero groups (or `::ffff:a.b.c.d`), otherwise the usual form.

- **Raw IP** (no link-layer header; no `eth.*`). The link type is taken from the pcap header or from the IDB in pcapng.
  - 101 (`LINKTYPE_RAW`) and DLT_RAW 12 and 14: by the high nibble of the first byte: 4 is IPv4, 6 is IPv6, any other
    version and an empty frame give only `frame.*`. A frame with fewer than 8 bytes captured is not dissected at all (even
    with version 4 or 6); `orig_len` does not matter here.
  - 228 (`LINKTYPE_IPV4`): no length threshold. One IPv4 byte gives `ip.version` and `ip.hdr_len`.
    With a version 6 header, 4.0.17, 4.2.2, 4.2.6 and 4.4.19 show only the IPv6 layer and a single
    `ip.version`. On 4.6.10, the IPv4 layer hands off to IPv6 and the version appears twice (`6|6`).
    For an invalid version such as 1, the earlier releases label `-e ip` as
    `Internet Protocol, bogus version (1)` and 4.6.10 prints `ip`. The only IP field in this case
    is `ip.version`. An empty frame has neither a label nor a version.
  - 229 (`LINKTYPE_IPV6`): always the IPv6 dissector, any version gives `ip.version` and `ipv6.version` with that number, the rest
    only for version 6. An empty frame: nothing.
  - The other types (0, 7, 9, 10, 11, 13, 113 ...) give only `frame.*` for now, as unsupported; tshark does not read 15 at all.
- **`ip.len` equal to 0** (TSO, on Ethernet too): tshark shows the packet length from the frame (`orig_len` minus the link headers,
  modulo 65536), does not treat it as "Bogus IP length", and keeps dissecting the packet as usual.
- **A packet inside an ICMP error** (ICMP types 3, 4, 5, 11, 12; ICMPv6 types 1-4): tshark dissects the embedded packet
  again, and the fields repeat in dissection order (`ip.version` = `4|4`, `ipv6.nxt` = `58|6`). Rules:
  - The embedded part starts after the 8 bytes of the ICMP header. If there is not a single byte after them, there is no embedded packet.
  - ICMPv4: an embedded packet with version 6 goes to `ipv6`, any other to `ip` (with a version other than 4, only `ip.version`).
    ICMPv6: the embedded packet is dissected only with version 6, otherwise it is just `Data`.
  - A redirect (type 5) cuts the embedded packet to `4 * (low nibble of the first byte) + 8` bytes, regardless of version.
  - An embedded TCP inside IPv4: no `tcp.seq_raw`; inside any packet, no `tcp.len`.
  - An error inside an error: **[4.2, 4.6.0-4.6.9]** dissects its embedded part too, with no depth limit (`4|4|3`), **[4.6.10+]**
    stops at an ICMPv4 error inside an error (its embedded part is shown as data). An ICMPv6 error inside an ICMPv4 or ICMPv6 error is
    dissected in every release (#1273; whole and cut at every byte on 4.2.2, 4.4.19 and 4.6.10, two and three errors deep).
- **Length minimums:** `tcp.srcport`+`tcp.dstport` and `udp.srcport`+`udp.dstport` appear only together, from 4 bytes
  of header. ICMPv4 shorter than 6 bytes gives nothing (not even type and code), ICMPv6 gives `icmpv6.type` from the 1st byte.
  `ipv6.plen` and `ipv6.nxt` come together: a header shorter than 7 bytes gives only the version.
- **IPv4:** `ip.len` less than `ip.hdr_len` ("Bogus IP length"): nothing after `ip.len`. A header with options whose
  options parsing runs past the captured bytes (for example, 20 bytes with `ip.hdr_len`=24, or a chain of NOPs) loses `ip.dst`.
  A bad option length (less than 2 or beyond the header) does not stop parsing.

- **UDP** (`udp`, `udp_app`):
  - `udp.length` less than 8 ("Bad length"): nothing after the field, neither `udp.checksum` nor any protocol above. Exception: IPv6 with length 0
    is a jumbogram (the length is taken from the packet and dissection continues).
    `-Y _ws.malformed` finds the frame, also when an ICMP error quotes the datagram (#869). A length
    beyond the packet is malformed as well, but not in a quote. With `ip.len` 0 the frame gives the size of the packet.
  - The protocol above sees only `udp.length - 8` bytes, but no more than is actually in the packet (`ip.len`, `ipv6.plen`,
    the frame length); "truncated" for HTTP is counted the same way.
  - Dissector selection (`udp_app`): first the **lower** port, then the higher, then heuristics. 53, 5353, 5355 are DNS, 1900 is HTTP (SSDP).
    A port owned by another dissector (`crates/oxishark-core/src/ports.rs`, about 190 ports) stops the search: a DNS-like
    datagram there is not DNS. The table was obtained by scanning all 65535 ports (`tools/oracle/scan_ports.py`, with a query and a response, as
    destination and source port) on 4.2.2, 4.4.19 and 4.6.10. Version-dependent: **[4.2]** 853, 5678, 21105, 21106; **[4.4]** 853, 3702, 5678, 8472, 30511; **[4.6]** 502, 2002, 2003, 3702,
    4059, 6277, 7010, 7943, 8472, 30511. Dependent on direction, type or length: 1755 (destination or response), 1985 and 2029 (destination
    only), 8755 (source only), 6543 (length 32, 52, 56, 64), 17224 and 17225 (length from 40). Port 5000 also claims something
    on very short data (4 bytes): not modeled.
  - DNS heuristic (`dns::heuristic`, the same in 4.2.2 and 4.6.10): data length greater than 12; `flags & 0x7800 == 0` (opcode 0);
    query: qd=1, an=0, ns=0; response: qd≤1, an≤100, ns≤10; ar≤10; qd+an≠0; `qd*6 + (an+ns+ar)*11` not greater than the length after the header.
    The declared length is used, not the captured one.
    tshark 4.0.17 (#1030) asks for less: the same opcode, query and count limits, but no `qd+an≠0` and no room for the records, so a
    port nobody owns takes a 13-byte response header with one label length (`4bd0 8180 0001 0000 0000 0000 03 77`) as DNS, cut or not.
- **IPv6, fragment header:** the upper layer is dissected only if the offset is 0 **and** M=0 (`v & 0xfff9 == 0`); for the first
  fragment (M=1) only `ipv6.*` and the fragment header (an IPv4 first fragment is dissected, flagged `fragmented`).
- **TCP:** `tcp.hdr_len` less than 20 ("bogus header length"): tshark adds `tcp.len` (from the declared length) and `tcp.hdr_len`
  and stops, with no ack, flags, window or checksum.
- **TCP options** (`tcp_options`): an option shorter than 2 or extending past the header's options area (`pos + len > hl - 20`) stops
  options parsing without an exception. An exception (parsing ends above TCP, HTTP is not reached) is thrown by options whose dissector reads past
  its own length: SACK (5) shorter than 10 bytes, if the D-SACK check fired (the first right edge not greater than ACK or inside the second
  block; `sack_throws`), 78 (Riverbed) of length 16 (parsing goes into Data), **[4.2, 4.6.0-4.6.9]** 21 of length 6 (4.6.10 no longer throws),
  and MPTCP (30) and Riverbed's probe (76), see the next list. The other types with a wrong length only produce a note. All of these were
  found by a kind × len scan on both versions.
- **What is read of a TCP option** (`option_fields`, #1289; every kind and length, cut at every byte, by the end of the segment and by the
  capture; 4.2.2, 4.4.19, 4.6.4 and 4.6.10). It decides whether missing bytes matter, and so whether the segment is read to its end:
  - A kind with a length of its own reads the option only when it has that length, and otherwise nothing behind the length byte: 3 bytes for
    kind 3; 4 for 2, 20 and 28; 6 for 6, 7, 11, 12, 13 and 21; 10 for 8; 16 for 78; 18 for 19; 5, 8 or 11 for 172 and 174. Kinds 4, 22 and 23
    have no content. Quick-Start (27) of length 8 is read up to the fourth byte. Experiments (29, 253, 254) need four bytes.
  - MPTCP (30), by subtype: 0 has the lengths 4, 12, 20, 22, 24, and otherwise is read up to the fourth byte; 1 has 12, 16, 24, otherwise three
    bytes; 3 has 8, 10, 16, 18, 20, 22, 28, 30, otherwise four; 4 is read whole; 5 has 4, otherwise three; 6 and 7 are read up to byte 12; 8 up to
    byte 4; the others up to byte 3. The numbers of subtype 2 (DSS) follow its flags, and the checksum is read when four bytes are left for it.
  - 76 by its third byte: `0c`, `0e` and `14` up to byte 4; `10` and `12` up to byte 8; an odd one by its high half: 0, 3, 4 up to byte 10, 1 up to
    14, 5 up to 18, 6 to 10 up to 8. The others up to byte 3.
  - The first field that does not fit decides: `_ws.malformed` when it ends behind the option, `_ws.short` when the capture ends before it.
  - Every other kind is read whole.
- **DNS** (`crates/oxishark-core/src/dns.rs`):
  - Names: a label 0x40..0x7f other than 0x41 gives `<Unknown extended label>` and returns
    the length up to the label byte (as the first label this is an exception; reached through a compression pointer it is an exception too:
    observed with tshark 4.6.4 on `edge_seed1.pcap` frame 2923 and `edge_seed2.pcap` frames 2665 and 2841, where a question name `c0 20` points
    at a byte 0x61 or 0x62 and tshark shows neither `dns.qry.name` nor `dns.qry.type`, and frame 2831 of `edge_seed1.pcap`, whose answer
    name points back at `03 www 42` and shows no `dns.a`); 0x41 is a bit-string label `\[xHH../N]` (it is not part of the name length, so
    only `name[..number of characters of the ordinary labels]` is output, and a name consisting of one such label throws an exception); 0x80 is an exception; a pointer
    loop: `<Name contains a pointer that loops>` for a pointer to `offset+2` (a tshark typo, fixed in master) or after
    255 jumps; a name of 254 characters or more: `<Name too long>`. The root is `<Root>`.
  - A record with `RDLENGTH`=0 is not dissected at all (no `dns.a` either). `A`/IN reads 4 bytes at the data offset, whatever the length is.
    `TXT`: the strings must add up exactly to `RDLENGTH`, otherwise parsing continues until an exception (fixed in master). Types that the
    dissector lacks, "default": read `RDLENGTH` bytes, an exception if they are not there.
  - **[4.0-4.2]** a record whose name+10+`RDLENGTH` runs past the captured data throws an exception (no `dns.a` either); **[4.4, 4.6]** truncates
    the subtree and decides by type.
  - An empty value (`Host:` with no value) is a value: an empty slot remains between aggregators (`a,,b`).
- **IPv4 options and `ip.dst`** (`ipv4_dst` in `dissect.rs`, found by fuzzing 24000 frames against both versions):
  - The first pass looks for LSRR (131) or SSRR (137) with a valid pointer (≥4, a multiple of 4, ≤ the length). If it finds one,
    `ip.dst` from the header is not added, and the address is taken from the option (the last one in the route). Otherwise `ip.dst` comes from the header.
  - The second pass adds `ip.dst` for each routing option (RR 7, LSRR, SSRR) with a valid pointer
    and a length of 3+4n: there can be several values (`a|b`).
  - An exception while reading (past the captured bytes, or an option shorter than the minimum of its dissector) ends the parsing of
    everything above IP; fields already added remain. Minimum lengths: RR(7), SEC(130), ESEC(133), QS(25) = 3; TS(68), SID(136),
    MTUP(11), MTUR(12), RA(148) = 4; CIPSO(134) = 6; TR(82) = 12; QS with function 0 or 8 = 8. An option running past the captured bytes
    is also an exception for these types. A wrong length (less than 2, beyond the header) silently ends the pass.
  - **[4.0-4.2]** options are parsed only if the whole header is captured; **[4.4, 4.6]** based on what is captured.
- **DNS** (`dns.*`): UDP on ports 53, 5353 (mDNS), 5355 (LLMNR) and TCP on 53 and 5353 is dissected. On any other
  UDP port tshark also tries a heuristic (the rule and the table of ports owned by other dissectors are in the UDP section above
  and in "Application protocol detection" below); there is no such heuristic over TCP.
  - `dns.id` and `dns.flags` appear together, from 4 bytes; the counts as bytes become available. A question (name, type, class)
    is added whole: a truncated question gives neither `dns.qry.name` nor `dns.qry.type`.
  - With opcode 5 (UPDATE) the counts are called `dns.count.zones` and so on; there is no `dns.count.queries/answers`.
  - Name: labels joined with dots, the root is `<Root>`, control bytes as `\a \b \t \n \v \f \r` or `\ooo`,
    hidden Unicode characters as `\uXXXX`, broken UTF-8 as U+FFFD (five-byte forms F8..FD are a single character).
    A name longer than 255 bytes gives `<name too long>` (4.2.2: `<Name too long>`); a pointer loop and an unknown label type
    are also special strings with different capitalization in the two versions; we do not replicate them.
  - TCP: each message is preceded by a two-byte length; a segment can carry several messages, and a length that is too short
    ends the message, with the remainder read as the next one. A length that announces more than the segment carries (issue #95; observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10 with
    `-T fields -e frame.number -e dns.id -e tcp.reassembled.length -e tcp.segment` on scapy captures of one flow with the messages
    cut at chosen places, and on 10 captures of 40 randomly segmented flows each; the cases are in `crates/oxishark-core/tests/dns_tcp.rs`).
    What lost, late and repeated segments do with reassembly on is the same as for HTTP: see "Lost, late and repeated segments" below.
    - **Reassembly off** (`-o tcp.desegment_tcp_streams:FALSE`), and only with `tcp.analyze_sequence_numbers` on (default;
      with it off every segment is read from its own first byte): the message is dissected as far as the segment goes (`dns.id`,
      no `dns.qry.name` if the question is cut), and the missing bytes are taken from the start of the next segments of the same
      direction, which show no `dns.*` fields; the segment in which they end continues with the next length after them. A single
      last byte (half a length) is dropped: the next segment starts with a new length. A length of 0 shows nothing. In a capture that starts
      in the middle, the bytes from before the first one seen have relative numbers just under 2^32: a message whose end is past that covers no
      later segment, and a segment that begins in a message and ends past that shows nothing (4.2.2 and 4.4.7, `START_SCRIPTS` in
      `tools/corpus/gen_tcp_cases.py`).
    - **Reassembly on**: an unfinished message is not dissected; the frame that completes it shows it, with
      `tcp.reassembled.length` (length including the two bytes), `tcp.segment.count`, `tcp.segment` (the frames, starting with
      the one that began the message) and `tcp.segments`. Whole messages after it in the same frame are shown too; an unfinished one
      at its end begins a new reassembly that starts at this frame. When only one byte (half a length) was waiting, the
      reassembly takes the whole next segment and `tcp.reassembled.length` is the size of the one byte plus that segment.
    - **A segment cut short by the capture** (snaplen) is not reassembled. With reassembly on it is read by itself **from its own first
      byte**, whatever message it lies in (so with every segment cut to 60 bytes, the ones in the middle of a long answer show what their
      bytes spell). A message in it that runs past the end of the segment (as it was sent, not as captured) covers the *whole* segments
      after it: they show nothing up to its end, unless a message that begins later has them. The message waiting for bytes, the one put
      together last and the ones begun in cut segments are looked up alike: the one that begins last in front of a segment has it or
      none does, and of two that begin at the same byte the newer one (4.2.2, 4.4.7 and 4.6.4; 1,995 conversations with every
      combination of six whole, cut and lost segments, and 5,000 random ones; with repeats and swapped segments on top 0.2% of the
      conversations still differ).
  - `dns.a` is taken from the first 4 bytes of data for any data length >= 1, and the record class must be IN (1; for
    mDNS the high bit of the class is ignored). Records with names in the data (NS, CNAME, SOA, PTR, MX, SRV, ...) and OPT
    are dissected: a name or option past the end of the message ends the parsing (tshark: "Malformed Packet"), and the other records
    after it give no fields.
  - **Rarer record types** (#674, `tools/corpus/gen_dns_types.py`, `corpus/synthetic/dns_types.pcap`; byte for byte on 4.0.17, 4.2.6,
    4.4.19 and 4.6.10; observed with `-T fields` and `-q -z io,phs` on captures that vary the record data and the data length). The
    readers go through the message, not through the data length of the record: a field is shown when it is read, and a read that
    runs off the message ends the dissection (a data length that is too short or too long changes only the fields that are
    computed from it).
    - NAPTR (35): `dns.naptr.order`, `preference`, then three strings with their length bytes (`flags`, `service`, `regex`) and a
      name; the name's length field (`replacement_length`, the number of characters shown, 6 for `<Root>`) comes after the
      name was read. The data length is not used at all.
    - HINFO (13): two strings; nothing is shown (and the message is malformed) unless both are in the message.
    - WKS (11): address, protocol and one `dns.wks.bits` per non-zero byte of the port bit map, which is the data after the first
      five bytes. A data length under five takes the rest of the message as the bit map and then ends the dissection.
    - MINFO (14): two names (`dns.minfo.r`, `dns.minfo.e`). NULL (10): the data as hex, `dns.null`.
    - CAA (257): flags (hex byte, `issuer_critical` is bit 0x80), a tag and a value. The value runs to the end of the data, so a data
      length under `2 + tag length` is malformed and shows only `dns.caa.flags`. `issue`, `issuewild`, `iodef` are chosen by
      comparing the tag with the word for as many characters as the tag has (`strncmp`): the empty tag and `iss` are `issue`,
      `issuew` is `issuewild`, `ISSUE` and `issuex` are `dns.caa.unknown`. The tag stops at a NUL, the value does not (it shows
      `\000`) and is cut after as many bytes as it has once each byte from 0x80 up is the three bytes of U+FFFD, so `a\xc3\xa9b`
      shows as `a` and one U+FFFD. Control characters in the value are escaped as in names.
    - String fields of NAPTR and HINFO and the CAA tag: a NUL ends the text, each byte from 0x80 up is one U+FFFD, controls stay as
      they are.
  - **DNSSEC records** (#674, `corpus/synthetic/dns_dnssec.pcap`, `tools/corpus/gen_dns_types.py dnssec`; byte for byte on 4.0.17,
    4.2.6, 4.4.19 and 4.6.10, fields and `io,phs`). Like the other record readers they follow the message, and a field is shown when it
    has been read. What is left of the data (`rdlen` minus what was read) is the size of a signature, key, digest or type bit
    map; a size of -1 takes the rest of the message, a smaller one is malformed, and 0 gives an empty field.
    - RRSIG (46): type covered, algorithm, labels, original TTL, expiration and inception (UTC, whole seconds: `May 18, 2033
      03:33:20.000000000 UTC` up to 4.4, `2033-05-18T03:33:20.000000000+0000` on 4.6), key tag, signer's name, signature (hex).
    - CDS (59) and CDNSKEY (60) are read like DS and DNSKEY and fill the same `dns.ds.*` and `dns.dnskey.*` fields (observed on
      `corpus/detect/detect_seed1.pcap` frame 56, a CDNSKEY record on 4.6.4; the generated DNSSEC capture has both).
    - DNSKEY (48): flags as `0x%04x` with `zone_key` (0x100), `key_revoked` (0x80), `secure_entry_point` (0x1) and `reserved`
      (`(flags & 0xfe7e) >> 1`, `0x%04x`; these two are not registered here, see #729), protocol, algorithm, `key_id` (the key tag of RFC 4034 appendix B over the data, the
      algorithm 1 variant included) and the key as hex. A data length under 4 shows `dns.key_id_buffer_too_short` instead of the
      key tag. An empty key reads `<MISSING>`, as do an empty DS digest and an empty NSEC3 salt (an empty signature reads empty).
    - DS (43): key tag `0x%04x`, algorithm, digest type, digest. NSEC (47): next name, then the type bit map.
    - NSEC3 (50): algorithm, flags (decimal, `opt_out` is 0x01), iterations, salt length and salt, hash length and the hash in base 32
      with the extended hex alphabet in lower case without padding (a last group that is not full needs one more byte in the message,
      or the record is malformed and the hash is not shown), then the type bit map.
    - Type bit maps: each type is one more `dns.resp.type`, so the column of an NSEC record reads `47,1,15,46,47`. A block is read
      to its end, and only after that found to be longer than the data, which makes the record malformed with its types shown.
      When the data is shorter than what was read before the bit map, blocks are read until the message ends.
      Behind a block that is longer than the data the next blocks are read as well, until the message ends.
    - Records of the other types (#1488, `tools/oracle/dns_records.py`; 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10). Their data is read to
      its end although no field of it is shown here, because the message is malformed when a read leaves it, and then the records
      behind it are missing: MD, MF, RP, AFSDB, X25, ISDN, RT, NSAP, NSAP-PTR, SIG, KEY, PX, GPOS, LOC, NXT, KX, CERT, A6, APL, SSHFP,
      IPSECKEY, DHCID, NSEC3PARAM, TLSA, HIP, OPENPGPKEY, CSYNC, ZONEMD, NID, L32, L64, LP, EUI48, EUI64, TKEY, TSIG, DLV, WINS and
      WINS-R, and from 4.6 on DSYNC (66). A type that tshark does not know is skipped by its length.
    - URI (256): besides its data tshark wants as many bytes of the message behind the weight as the name in front of the record
      takes, and four: a short target at the end of a message is malformed, and the same one with more records behind it is not.
    - HTTPS and SVCB: parameter 8 (`ohttp`) has no value from 4.6 on; before, its bytes are shown like those of an unknown kind.
  - **SVCB and HTTPS records** (#674, `corpus/synthetic/dns_svcb.pcap`, `tools/corpus/gen_dns_types.py svcb`; byte for byte on 4.0.17,
    4.2.6, 4.4.19 and 4.6.x, fields and `io,phs`). `dns.svcb.svcpriority`, `dns.svcb.targetname`, then parameters while the position is
    before the end of the data (on 4.4 and later the end of the message, if that is earlier). Each parameter adds `dns.svcb.svcparam`
    (shown as 1; it is there as soon as the parameter starts, also when its key cannot be read), `.key` and `.value.length`.
    A parameter takes what its kind reads from the message and the next one starts there, whatever its value length says:
    a port parameter with a length of 4 reads two bytes and the other two start the next parameter. Kinds: 0 mandatory keys
    (2 bytes each, while inside the value), 1 ALPN (length byte and text, repeated; a zero length shows an empty text), 2 no default
    ALPN (reads nothing), 3 port (one 2-byte read), 4 and 6 address hints (4 and 16 bytes each, repeated), 7 DoH path (4.2 and
    later: text, a NUL ends it), 32769 ODoH config (hex, `<MISSING>` when empty); every other kind shows its bytes as
    `dns.svcb.svcparam.value` (nothing when empty).
    Kind 5 (ECH, #730): 4.0 shows the bytes as `dns.svcb.svcparam.echconfig`, later releases read a list of configurations with
    the fields that TLS uses (`tls.ech.echconfiglist_length`, `tls.ech.echconfig.*`, ...), without a `tls` layer: the filter `tls` does
    not match.
  - **Configurations of Encrypted Client Hello**, in an `ech` parameter and in the `encrypted_client_hello` extension of TLS
    (#730, `tools/oracle/dns_records.py`; 20,000 random messages on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10, 30% of them cut by the capture,
    the same fields and marks). A list longer than what holds it is not read and marked (`tls.malformed.buffer_too_small`, which
    `_ws.malformed` matches). The length of a configuration only says where the next one starts: the key and the name are read
    with their own lengths, up to the end of the value, and a read past that end is malformed. The cipher suites and the
    extensions have to fit in the value (up to 4.6.9) or in the configuration (4.6.10); if not, they are marked and what follows is read
    where the value or the configuration ends. Suites that are no multiple of 4 bytes add `tls.malformed.trailing_data`. A last
    configuration that claims more than the list is marked; up to 4.6.9 the packet also ends there if the value has no such
    bytes. In DNS the next parameter starts at the end of the list, not of the value.
  - **EDNS options** (#675, `corpus/synthetic/dns_edns.pcap`, `tools/corpus/gen_dns_edns.py`; byte for byte on 4.0.17, 4.2.6, 4.4.19,
    4.6.4 and 4.6.10, fields and `io,phs`). The data of an OPT record (type 41) is read as options: `dns.opt` (shown as 1), `dns.opt.code`,
    `dns.opt.len` and `dns.opt.data` (hex; `<MISSING>` when the option is empty) for every option, set once the 4-byte header can be
    read. The next option starts where the last one was read to (not where it says it ends) while that is before the end of the
    data, which is the end of the message if that is earlier. Kinds: 5, 6 and 7 (DAU, DHU, N3U) one `dns.opt.dau`/`dhu`/`n3u`
    per byte; 8 and 20730 (client subnet) `family` (2 bytes), `netmask`, `scope`, then the rest of the option as `dns.opt.client.addr4`
    (family 1, padded with zeros to 4 bytes) or `addr6` (family 2, 16 bytes) or, for any other family, `addr` (hex, `<MISSING>`
    when empty), and more than 16 bytes of address are marked malformed whatever the family; 10 (cookie) `client` (8 bytes read from the message, so an option under 8 bytes runs into what follows it) and `server`
    (the rest of the option, `<MISSING>` when none); 11 `edns_tcp_keepalive.timeout` (only for a length of 2); 12 `padding` (hex,
    `<MISSING>` when empty); 13 `chain.fqdn` (the option bytes as text); 15 `ext_error.info_code` and `extra_text` (text up to a NUL);
    18 `agent_domain` (a name; 4.4 and later); 19 zone version (4.6 only): label count and type, then for type 0 the SOA serial
    (4 bytes read from the message, so the next option starts 6 bytes in) or for any other type the rest as `version`.
    Data too short for the information code of an extended error (or the label count and type of a zone version) reads
    nothing and does not move the position, so the data is read again as the next option. A record whose options end exactly
    at its length is fine; a read past the message is malformed with what was read so far shown. The version differences are only
    in which fields exist (see the glossary exceptions in `crates/oxishark-cli/tests/reports.rs`).
  - **Extraneous data**: bytes after the last record of a complete message give `dns.extraneous` (shows as `1`),
    `dns.extraneous.length` and `dns.extraneous.data` (hex without separators). A message cut by the snapshot or still
    waiting for its end in TCP shows the exception instead, not extraneous data.
- **HTTP/1.x** (`http.*`), TCP reassembly off, each segment dissected on its own. Versions 4.2 and 4.6 are the same here,
  except for `http.request.uri` on responses (see below).
  - Where it is dissected: TCP on ports 80, 3128, 3132, 5985, 8080, 8088, 11371, 1900, 2869, 2710, UDP on 1900 (SSDP,
    only the first message of the datagram). On the other TCP ports tshark runs a heuristic, see "Application protocol
    detection" below. A successful guess binds the conversation to HTTP (afterwards everything in it is dissected, also with
    reassembly off). A segment with the RST flag is not dissected.
  - Methods (case-sensitive): GET HEAD POST PUT DELETE TRACE CONNECT OPTIONS PATCH COPY LOCK MKCOL MOVE PROPFIND
    PROPPATCH UNLOCK REPORT NOTIFY SUBSCRIBE UNSUBSCRIBE M-SEARCH BCOPY BDELETE BMOVE BPROPFIND BPROPPATCH POLL SEARCH
    CHECKIN CHECKOUT UNCHECKOUT VERSION-CONTROL LABEL MERGE MKACTIVITY MKWORKSPACE UPDATE BASELINE-CONTROL
    SSTP_DUPLEX_POST. Each of them but M-SEARCH also with one `M-` in front of it (RFC 2774, `M-POST`), which stays in
    `http.request.method` (#1392).
    The request line is split on the first two spaces; `http.request.uri` and `http.request.version` are always output
    (with a bare `PUT` they are empty, which shows up in the list as `/|`).
  - Response line: starts with `HTTP/` (not `HTTPS/`) or `ICY`; the code is three characters after the first space (spaces
    are skipped) parsed by `strtoul`: `abc` gives 0, `2a0` gives 2, `-20` gives 4294967276; if one of the three characters is a space
    (`20 `), there is no code, but the message is still a response and the headers are read.
  - Kind of a message (#757, 4.2.2): `http.request` and `http.response` are boolean fields that exist only when true:
    `-T fields`, `json` and `ek` print `True` (`-E occurrence` and the aggregator apply as to any field),
    `http.request == 0` matches no frame and `http.request != 1` none either. A frame has one value per message, so three
    requests pipelined in one segment give `True,True,True` (`web/examples/httppipe.pcap`, frame 4). They were probed
    with one TCP segment per case to port 80, `-T fields -e http.request -e http.response`, reassembly off and on:
    - every status line gives `http.response`, also one with no code (`HTTP/1.1 2`, `HTTP/`, `ICY 200`) and, with
      reassembly off, one cut before its line end (`HTTP/1.1 20`);
    - a request line gives `http.request`, except `NOTIFY`, `SUBSCRIBE` and `UNSUBSCRIBE`, which give neither (tshark has
      `http.notification` for them, not implemented); header lines with no start line give neither;
    - the value belongs to the header section, not to the start line: a second start line among the headers changes
      the kind, and only the last one shows (`GET /a`, `Host: h`, `GET /b`, blank line: two `http.request.method`, one
      `http.request`; `GET /a`, `HTTP/1.1 200 OK`, blank line: `http.response` only; `GET /a`, `NOTIFY /n`: neither);
    - data that ends in the method (`GET`, `GET `) or in a header line with no colon yet (`GET /a HTTP/1.1`, then `Ho`)
      shows the other fields and no kind; `GET /`, `Host:` and a finished line with no colon have it. This is what
      a request cut inside a header name looks like with reassembly off;
    - with reassembly on, the segment that completes the message has the value, like the other fields.
  - Headers: the name is case-insensitive, with the colon immediately after the name (`Host :` and `Host\t:` do not match). `Host`
    has spaces and tabs trimmed on the left. `Content-Length` only from digits (a `+` in front and white space
    with anything behind it are fine: `+5`, `5 5`, and also `-0`; `5abc`, `0x10`, `-1` and an empty value are not) up to 9223372036854775807; the last
    value wins, a bad value cancels the earlier one (and gives no field). A line starting with a space or tab
    is a continuation and no header itself (` Host: q` gives no `http.host`, `\tContent-Length: 2` no length). The header lines
    after it are read as usual, whether it follows the request line, the status line or another header, and also after two
    of them: `GET /a`, `\tfoo: 1`, `Host: h` gives `http.host` `h`; `Host: h`, ` a: b`, `Host: j` gives `h,j`; a `Content-Length`
    or `Transfer-Encoding` after it counts for the body (#759; 4.2.2, 47 payloads to port 80 and UDP 1900, reassembly off and
    on). A continuation line with no colon ends the headers like any line with no colon. A request or response line in the
    middle of the headers starts a new message. A line without a colon ends the headers, and the body starts with that line itself.
  - Headers shown as text (#1241): `User-Agent`, `Content-Type`, `Server`, `Referer`, `Cookie`, `Set-Cookie` and `Location` give
    `http.user_agent`, `http.content_type`, `http.server`, `http.referer`, `http.cookie`, `http.set_cookie` and `http.location`
    (`Accept`, `Accept-Encoding`, `Accept-Language`, `Connection`, `Transfer-Encoding`, `Cache-Control`, `Last-Modified`, `Upgrade`,
    `Range` and `Content-Range` (4.2 on), `Proxy-Authenticate`, `Proxy-Authorization`, `WWW-Authenticate` and the five
    `Sec-WebSocket-*` headers work the same way: `http.accept` to `http.sec_websocket_version`),
    in requests and responses alike and in the order of the headers. Every repeated header is a value of its own
    (4.2.2, 4.4.19 and 4.6.10, reassembly off and on; `text_headers` in `tools/corpus/gen_http_header.py`):
    - blanks and tabs in front of the value are dropped, those behind it stay; a header with nothing or only blanks behind the
      colon is there with an empty value. No limit on the length was seen (values of 20000 bytes);
    - the text of a continuation line is not part of the value. The `Content-Type` of a part of a multipart body is no
      `http.content_type`;
    - a header cut by the end of the segment shows what is there with reassembly off (`Server:` an empty value, `Server`
      nothing). With reassembly on all of them are on the segment that completes the message;
    - known gap: a `Cookie` whose text, counted with three bytes for every byte >= 0x80, runs past the end of the data is an
      exception in tshark. `http.cookie` itself is shown and the headers behind it are not; oxishark shows them;
    - known gap, for `http.host` too: a line with no colon ends the headers, `Content-Length` counts from that line, and header
      lines behind these bytes are a message of their own (`Content-Length: 5`, `zzz`, `Host: two`). With reassembly on and the last
      body bytes in a later segment tshark shows that message as well, oxishark only the first one;
    - `http.cookie_pair` is not implemented.
  - A message with no request/response line: the first line must be a header (`name:` made of letters, digits and
    `!#$%&*+-.\^_`|~`, non-empty), then the headers are read, and the body is the entire remainder. One empty line (CRLF)
    before the message is skipped, two are not. Only CRLF: a segment, a UDP datagram or the rest of a segment behind a
    complete message that starts with a lone LF or a lone CR shows no `http.*` field, whatever follows (`\nPOST /a HTTP/1.1`, `\nHTTP/1.1 200
    OK`, `\nHost: h`; #301), and the messages behind it in the same segment are not read either. The next segment is. The
    same with reassembly on, where such a segment does not start a reassembly (4.2.2, 41 cases on ports 80, 8080, 1900 and a
    free one; the issue saw it on 4.4.19 and 4.6.10 too). A line ends at the first CR or LF.
  - Data that starts no message is still `http` in `-z io,phs` and for `-Y http`, without fields, when the payload goes to HTTP:
    from the first segment of the conversation that held a request or a response on (a `NOTIFY` does not count), also behind a
    message in the same segment (`http:http`), with reassembly on and off (#264, #43; `corpus/http_cuts`).
  - A segment the analysis calls a retransmission, out of order or a keep-alive is not dissected, with reassembly off too (a
    spurious retransmission is, up to 4.4), and leaves no trace: `abcdefgh` at 28, `GET /a HTTP/1.1` at 1, `ijklmnop` at 36 with
    `-o tcp.desegment_tcp_streams:FALSE` shows `tcp` on all three frames (port 80), and on port 5001 the heuristic does not take the
    conversation. Nor does such a `101` with `Upgrade` or an HTTP/2 preface end HTTP, or a `CONNECT` or its 200 open a tunnel
    (4.2.2, 4.4.7 and 4.6.4; `LATE_CASES` in `gen_tcp_cases.py`).
  - Body: 1xx/204/304 have none, whatever the headers say, but a `Content-Length` on them takes the bytes that are there, unless the
    headers say chunked too: `HTTP/1.1 304 X`, `Content-Length: 5`, `Transfer-Encoding: chunked`, blank line and a `201` in one segment
    show `304,201` (4.2.2, 4.4.7 and 4.6.4, reassembly on and off; `NO_BODY_CASES` in `gen_tcp_cases.py`). Otherwise
    `Transfer-Encoding: chunked` takes precedence over `Content-Length` (see "Chunk size lines" below for the sizes); after the zero chunk come trailers up to an empty line, and an
    empty line in front of the first chunk eats the remainder. Chunk data that runs past the
    segment, and up to 4.2 a last chunk with nothing behind its size line, make the packet malformed: the message keeps its fields and
    nothing after it is read. Then `Content-Length` bytes.
    With no length: a request has no body; for a response, for a "foreign" message and for NOTIFY/SUBSCRIBE/UNSUBSCRIBE the body runs to the end of
    the data. The next message starts right after the body. In a truncated frame (`orig_len` greater than captured),
    a chunked body eats the remainder, and a request line cut off at a CR at the end of the data does not count as a message.
  - Strings: ASCII only, a byte >= 0x80 gives U+FFFD (even valid UTF-8), NUL truncates the value, `\a \b \t \n \v \f \r`
    are written as escape sequences, other control characters as they are.
  - **Versions:** 4.6 adds to a response frame an `http.request.uri` taken from the request (4.2 does not). The oracle
    (`tools/oracle/tshark_table.py`) removes this field from responses with no request in the same frame; the generator does not put
    requests and responses in one frame. Another inaccuracy (known gap): the stream state of the guess is not
    replicated.
- **`tshark` 4.6 doubles the backslash** in `-T fields` output (`\\032` instead of `\032`). The oracle
  (`tools/oracle/tshark_table.py`) checks this with a probe packet and normalizes the output to the 4.2 form.
- For comparison `-T fields` is better than JSON: the values are strings anyway, and JSON has duplicate keys
  (`ip.addr`, `tcp.port`) and keys with free text.
- **Malformed frames:** tshark outputs the fields it managed to read before the end of the data. A truncated IP header
  (20 bytes of frame with `ip.len`=40) still gives `ip.version`, `ip.len`. With an invalid header
  length (`ip.hdr_len`=8) the `ip.len` field is empty. With `ip.len`=65535, larger than the frame, TCP is still
  dissected. The analyzer will have to replicate this "partial" logic.
- **IPv4 fragments** without defragmentation (`-o ip.defragment:FALSE`): UDP fields are present only in the first fragment.
- **HTTP** with reassembly disabled: `http.response.code` and `http.content_length` only on the frame
  with the headers, not on the following body segments.
- **loopback** on Linux comes as Ethernet with zero MAC addresses, so `eth.*` is present but empty.
- Not checked: IPv6 on real traffic (IPv6 on lo is unavailable in the container), packet loss and
  reordering, TLS, QUIC, VLAN on real traffic.

## TCP conversations and sequence analysis (issue #31)

Implemented in `crates/oxishark-core/src/flow.rs` and checked by `python3 tools/oracle/run_all.py compare --mode flows`
(tshark with `tcp.analyze_sequence_numbers:TRUE`, `tcp.relative_sequence_numbers:TRUE`, desegmentation off) on all
corpora: 100% of the `tcp.stream`, `tcp.seq`, `tcp.ack`, `tcp.nxtseq` and `tcp.analysis.*` cells on tshark 4.2.2 and
4.6.10 (`make oracle` runs it with `--min 100`). Display filters on these fields are checked by `tools/oracle/filters.py`.
The rules below are what the comparison found; **[4.2]** and **[4.6]** mark the differences between the releases
(4.6.0 to 4.6.9 and 4.6.10 behave alike here).

**Conversations.**
- A conversation is the 5-tuple, both directions. `tcp.stream` counts conversations in order of first sight. The
  conversation exists once ports, sequence number, flags and window were read: **[4.2]** at least 16 bytes of TCP are
  captured, **[4.6]** 14 (the window is not needed until the analysis).
- A pure SYN on a conversation whose direction already has a base sequence number starts a **new** conversation (new
  `tcp.stream`, `tcp.analysis.reused_ports`) when its sequence number differs from the base or the conversation saw a
  RST or FIN. Otherwise it is a retransmitted SYN: the next expected number is set back to the highest number that can
  still be acknowledged, and the analysis (marked as retransmission) goes on in the same stream.
- A SYN-ACK with another sequence number than the base: **[4.2]** same conversation, the number becomes the new base,
  `reused_ports` is set; **[4.6]** a new conversation (also after a RST or FIN, even with the same number).
- Conversation state is created even for a frame the later dissection throws on (a bad option).

**Relative numbers.** The base of a direction is the SYN's sequence number, or the sequence number minus one for the
first segment seen when there was no SYN; the base of the other direction is `ack - 1` of the first segment with ACK.
`tcp.seq` and `tcp.nxtseq` are relative to the sender's base, `tcp.ack` (only with the ACK flag set, else raw) to the
other direction's base. Both preferences must be TRUE. `tcp.nxtseq` is the relative sequence number plus the segment
length (plus 1 for SYN or FIN) and exists only when the segment length is known (not an IP fragment, not a header quoted
in an ICMP error, reported length at least the header length). **[4.2]** relative numbers and the bases are only applied
to a segment whose length is known; **[4.6]** to every segment that is not quoted in an ICMP error, so an IP fragment gets
a relative `tcp.seq` there. A header quoted in an IPv4 error shows `tcp.seq` raw and has no `tcp.seq_raw`. A header length
field below 20 ends the dissection after `tcp.hdr_len`: stream and sequence number only.

**The scaled window** (#1241; 4.2.2, 4.4.19, 4.6.4 and 4.6.10; `WINDOW_CASES` in `tools/corpus/gen_tcp_cases.py`). `tcp.window_size` is
there whenever `tcp.window_size_value` is: 16 bytes of the header captured and a header length of at least 20, also in a header
quoted in an ICMP or ICMPv6 error. It is what the Info column prints as `Win=`:
- A segment with SYN shows the window as sent. Any other one shows it shifted by the window scale of its sender, at most 14
  (an option of 15 or 255 counts as 14).
- When a SYN-ACK arrives and one of the two sides has not offered a scale, neither side is scaled. With only the SYN or only the
  SYN-ACK in the capture, the side that is known is scaled and the other is not; a conversation seen from the middle is not.
- A repeated SYN or SYN-ACK with the option replaces the scale, one without it keeps the old one.
- The option also counts in a segment that is not a SYN, from the next segment of that direction on. One in front of an
  option that throws counts, one behind it does not.
- **[4.2, 4.4]** a segment whose length is not known (an IP fragment, a header length beyond the segment, a header quoted in
  an ICMP error) shows the window as sent; **[4.6]** scales it as well.

**The times of the conversation** (#1241, the same releases). `tcp.time_relative` is the time since the first segment of the
conversation, `tcp.time_delta` the time since the one before it in the file, whichever direction; both are 0.000000000 on the first
one and negative when the capture goes back in time.
- They need the 20 fixed bytes of the header captured and a header length of at least 20. They are read before the options,
  so an option that throws does not hide them.
- A segment that shows no times still moves the clock if it has a stream number: a header cut behind the window, a header length
  below 20, a header quoted in an ICMP error (that one shows times as well).
- A new conversation on the same ports starts again at 0.
- `tcp.relative_sequence_numbers`, `tcp.analyze_sequence_numbers`, `tcp.desegment_tcp_streams` and a display filter change
  nothing. `tcp.calculate_timestamps` and `tcp.default_window_scaling`, which do in tshark, are not supported here.

Known gaps: a segment in a reassembled IP datagram has none of the three (it has no conversation analysis at all, see
"TCP over fragmented datagrams" below), and the segment behind it counts from the one before the datagram. Times beyond the
year 2262 do not fit. Whether a SACK option shorter than 10 bytes throws depends on the ACK number, for which tshark takes the
relative one (with `tcp.relative_sequence_numbers:TRUE`) and oxishark the one in the header, because it reads the options before
it knows the conversation: a window scale behind such an option can count in one and not in the other. A SYN quoted in an ICMP
error with its options cut off by the end of the quote can leave another scale for the segments that follow (not worked out;
7 of 202,999 random segments, most of them broken on purpose). `-2` refuses the three fields, as it does `tcp.stream`.

**When the analysis is shown.** The analysis runs before the options are read but is shown after them, so a TCP option
that throws hides it, and the payload dissectors (HTTP, DNS) as well. What throws is described under the TCP options in
the rules above: options cut by the end of the capture throw only where tshark reads the missing bytes, non-zero padding after the end-of-options byte and an option
that reaches past the declared header throw when the capture or the segment ends before that header (**[4.2, 4.4, 4.6.0-4.6.9]**,
probed on 4.2.2, 4.4.19 and 4.6.4 with 17,490 option areas; 4.6.10 goes on with the analysis), some lengths of kinds 21, 30 and 76 always throw, and Riverbed's kind 78 with length 16 throws
only after the analysis (the analysis is shown, the payload is not dissected). In a header quoted in an ICMP error an option
of kind 5, 21, 30 or 76 with a length that would throw does not: the options and the payload behind it are read. `tcp.analysis.*` fields exist only if the
analysis created a result for the segment; `initial_rtt` only then.
**[4.6]** the analysis runs only if the window field is captured (16 bytes of TCP).

**Subdissectors.** With the analysis on, a segment flagged retransmission, out-of-order or keep-alive is not handed to HTTP or DNS
(preference `tcp.no_subdissector_on_error`, on by default): their fields are absent. That is the whole story with reassembly off
(**[4.6]** a fast or spurious retransmission is dropped too, up to 4.4 it is read); with reassembly on it depends on the flag, the
release and what was read before: see "Lost, late and repeated segments" below.
A *spurious* retransmission (a segment entirely below the peer's last ACK) is different between releases
(`corpus/tcp_cases`, `tools/corpus/gen_tcp_cases.py`, issue #349): with reassembly on (`tcp.desegment_tcp_streams:TRUE`) its
`http.*` fields are absent on 4.2.2, 4.4.19 and 4.6.10; with reassembly off they are present on 4.2.2 and 4.4.19 and absent on
4.6.10. Seen on `bigFlows.pcap`: 208 of the 432 differing cells were such retransmissions of complete one-segment responses.

**The analysis** checks, in this order of precedence: zero-window probe (1 byte at the next
expected number into a zero window); zero window; lost segment (sequence number above the next expected one, not RST;
this also stops the bytes-in-flight figure until an ACK comes from the other side); keep-alive (0 or 1 byte one below the
next expected number); window update; window full; keep-alive ACK; zero-window-probe ACK; duplicate ACK; reset of the
duplicate count when the ACK number changes; ACK of a segment never seen (`ack_lost_segment`, or a window update when a
zero-window probe's byte was taken); retransmission family; the unacknowledged-segment list; ACK matching (`acks_frame`,
`ack_rtt`); bytes in flight and bytes since the last PSH. Details that matter:
- The fast-retransmission check goes before out-of-order (preference `tcp.fastrt_supersedes_ooo`, on by default), and fast and
  spurious retransmissions also carry the generic `tcp.analysis.retransmission` field.
- `tcp.analysis.duplicate_ack` appears twice (`1|1`) on a duplicate ACK: once as the flag, once with the count and the
  frame of the first ACK.
- `tcp.analysis.rto` and `rto_frame` accompany a retransmission: the time since the oldest unacknowledged segment at or
  above the sequence number (or since the highest sequence number seen).
- The out-of-order threshold is the handshake round trip (`initial_rtt`), 3 ms before it is known.
- At most 10000 unacknowledged segments are kept per direction. The window-full test uses the
  window as sent, shifted by the scale unless the window scale is not known yet or this is the first ACK.
- **[4.2]** the ACK of a segment never seen compares against the contiguous tail starting at the ACK; **[4.6]** walks
  the list for the contiguous run above the ACK (`ack_lost_segment` is then always set).
- **[4.2]** retransmission, fast retransmission and out-of-order use separate time bases (last ACK from the other side, the
  highest sequence number seen); **[4.6]** one: the time since the last segment seen from the other side, and fast
  retransmission is also recognised when SACK blocks show the segment was not received (at least two duplicate ACKs, within 20 ms).
  A segment already in the unacknowledged list is never out-of-order in 4.6 and is marked for Karn's rule.
- **[4.2, 4.4]** two more rules 4.4.19 shares with 4.2 (#662; `tools/corpus/gen_flows.py` seeds 1 and 2, `corpus/synthetic/edge_seed100.pcap`, compared with
  `tcp.analyze_sequence_numbers:TRUE`): the first data segments of a stream captured without its handshake already carry
  `tcp.analysis.bytes_in_flight` and `push_bytes_sent` (**[4.6]** prints them only after an ACK from the peer), and a segment that
  fills a gap left by a lost one is `out_of_order` (**[4.6]**: `retransmission` with `rto`). The ACK of a segment never seen
  still follows the **[4.6]** rule on 4.4.19.
- **[4.2, 4.4]** a time base that is negative (the capture's timestamps go backwards) never satisfies the time-window tests.
  Observed with `corpus/synthetic/tcp_back_ooo.pcap` (generator `tools/corpus/gen_backts.py`; handshake, then seq 201 stamped
  +100 ms and seq 101 stamped +90 ms): 4.2.2 and 4.4.19 report frame 5 as plain retransmission, `rto` -0.010000000,
  `rto_frame` 4, not out-of-order. In `tcp_back_fast.pcap` (two segments, four ACKs of the first at +20..+23 ms, then a
  retransmission of the second stamped +15 ms) they report retransmission with `rto` 0.004000000, `rto_frame` 5 and no
  `fast_retransmission`. The control `tcp_back_fast_fwd.pcap` (retransmission stamped +30 ms) is a fast retransmission.
  Command: `tshark -r - -T fields -o tcp.analyze_sequence_numbers:TRUE -o tcp.desegment_tcp_streams:FALSE -e tcp.analysis.*`.
  **[4.6]** is unchanged: the same captures give a plain retransmission for the first (as in 4.2) and a fast retransmission for
  the second (4.6.10: frame 10 carries both `retransmission` and `fast_retransmission`).
- **[4.6]** a partial ACK (inside a segment) creates the analysis result: `acks_frame`, `ack_rtt` and the new
  `tcp.analysis.partial_ack`; an ACK for a retransmitted segment adds `tcp.analysis.ambiguous_ack`. 4.2 has neither field
  (the oracle asks tshark only for fields its release knows). 4.4.19 has `partial_ack` but no `tcp.analysis.ambiguous_ack`
  field at all (`tshark -G fields`; no capture of `corpus/` shows it, #584): it never prints it.
- **[4.6]** a window update on a segment that carries a SACK option is turned into a duplicate ACK by the SACK option
  dissector (the count goes up, `window_update` disappears). 4.2 keeps the window update.
- **[4.6]** the bytes-in-flight figure starts disabled and is enabled by the first ACK from the other side; **[4.2]**
  starts enabled. SACK blocks (up to 3 in 4.2, 4 in 4.6; the blocks of the last SACK option) are subtracted from it.

**Bounds.** tshark keeps all conversations and all unacknowledged segments. oxishark bounds the table (`Limits`: 100,000
conversations, 2,000,000 unacknowledged segments over all of them; the environment variables `OXISHARK_MAX_FLOWS` and
`OXISHARK_MAX_SEGMENTS` change them, 0 removes a bound). Past a bound the conversations seen longest ago are dropped,
a tenth of them at a time; a later segment of a dropped conversation starts a new one (`tcp.stream` keeps counting, so
numbers stay unique, but the analysis of that conversation restarts). Below the bounds the output is the same as tshark's;
the per-conversation cost is in `docs/benchmarks.md`.

**Web page.** The page keeps frames and dissects them on demand; the conversation state cannot be replayed for one frame,
so `Session` works out what the earlier frames add to a frame once when it arrives and stores it (a `Note`: about 110
bytes for a TCP segment, 24 or 48 for a UDP datagram, a DNS message or an echo reply) next to the frame.
The note of a frame that ends a TLS Certificate message holds the certificates as `tls.handshake.certificate` does; the fields inside
them are read again when the frame is shown or a filter asks for them, because their text takes a third more memory.

Relative times in filters use decimal seconds. With tshark 4.6.10, run
`tshark -r web/examples/varied.pcap -T fields -e frame.number -Y "tcp.analysis.ack_rtt == 0.000012000"`
and repeat with `tcp.analysis.initial_rtt == 0.000022000`. The first matches are frames 2 and 3,
respectively. On `web/examples/bad.pcap`, `tcp.analysis.rto == 0.010000000` matches frame 5.

**Not done.** MPTCP, SCPS and the contiguity fields of 4.6
(`tcp.analysis.flow`) are not produced.

## TCP reassembly of HTTP (issue #31, step 3)

Implemented in `crates/oxishark-core/src/reasm.rs` (and the message scanner in `http.rs`); on by default, as in tshark,
and switched off with `-o tcp.desegment_tcp_streams:FALSE` (the stage 0 and flows oracle modes do that). Checked by
`run_all.py compare reasm --mode reasm` (tshark with `tcp.desegment_tcp_streams:TRUE`): 100% of the cells, including
`tcp.reassembled.length`, `tcp.segment.count`, `tcp.segment`, `tcp.segments` and the `http.*` fields, on the generated
HTTP conversations of `corpus/reasm/` (one request at a time, no loss, segments cut at the MSS or at random places;
tshark 4.2.2 and 4.6.10; `tools/corpus/gen_reasm.py`). `corpus/reasm_edge/` (pipelined messages, loss, reordering,
repeats, tiny segments) agrees on 100% of the cells on 4.2.2, 4.4.7 and 4.6.4; `make oracle` checks it.

**What is produced.** The frame that completes a message carries the message's fields (`http.*`) and
`tcp.reassembled.length` (the bytes of the message), `tcp.segment.count`, `tcp.segment` (the frame numbers, one value
each) and `tcp.segments` (present). The earlier frames of the message carry no `http.*` field at all.
`tcp.reassembled_in` (shown on the earlier frames, naming the completing one) comes only with `-2`: tshark without it
shows nothing on them, and so does oxishark. (A segment that comes when the message is finished shows it in one pass, too:
see "A late segment" below.) With `-2` and no `-R` (#89), the first pass runs the conversation table over every
frame and remembers, for each segment listed in `tcp.segment` of the frame that ends a message, that frame (a `u32` pair,
at most 4,000,000, shared with `ip.reassembled_in`; beyond that the run stops with the "exceeds memory budget" error). The
second pass adds the field to the earlier segments, where `-Y` sees it too. With `-R` oxishark refuses the field (tshark
numbers the frames differently there). Observed with tshark 4.0.17, 4.2.2, 4.2.6, 4.4.19, 4.6.4 and 4.6.10 on the corpus and
on generated TLS conversations (`tools/oracle/tcp_reassembled_in.py`): the same rows on every capture in order and on all but
about 1 frame in 3,000 of damaged ones. What differs: tshark names the last segment of a message that the capture ends before
it is whole (`tcp_back_fast.pcap`, `tcp_back_fast_fwd.pcap`, a TLS record header cut in two segments at the end; with `-c N` the same happens at the cut: `-2 -c 5` on `http_reassembly.pcap` shows frame 4 as `4 5`, the last frame read, 4.2.2, while oxishark shows nothing). The oracle skips `dns_tcp_retrans.pcap` and `edge_seed100.pcap` on 4.0.x, a frame that belongs to two messages in the making
shows both frames in tshark (`120,119`) and one here, a segment whose bytes conflict with those of its message shows the frame in tshark although `tcp.segment` does not list it, and the messages with lost, late or repeated segments differ as
`tcp.segment` does. On 4.0.17 tshark shows no segments for some damaged TLS messages that the other releases do. A message in
one segment is not reassembly: no field.

**When the HTTP dissector asks for more.** The rules below were found by comparing; they are tshark's behaviour as
observed, not necessarily its intent.
- The headers are cut (no blank line yet), or the last line is unterminated: one more segment is awaited, and the
  segment that completes the headers joins the message whole, so `tcp.reassembled.length` counts all bytes received in
  order up to its end.
- **Where a message starts** (4.2.2, `corpus/tcp_cases` and `corpus/http_cuts`, #853, #854). One blank line (CRLF) in front of the first
  line belongs to what came before: the bytes a `Content-Length` promises are counted from the end of the headers, and
  `tcp.reassembled.length` leaves the blank line out. Example, port 80: `\r\nPOST /b HTTP/1.1\r\nContent-Length: 4\r\n\r\nxx`, then `xx`,
  then a `GET`: the second frame shows the `POST`, the third the `GET`. Of several start lines in one header section
  the message starts at the first one (its length counts all of them). When the segment cuts the start line behind the
  blank line (`\r\nGET /a HT`, `\r\nHTTP/1.1`, or behind a complete message `...\r\n\r\n\r\nGET /a HT`), the line is waited for if its first
  byte is printable ASCII and the segment with the rest shows the message; except when exactly one byte follows the blank
  line (`\r\nG`, then `ET /a HTTP/1.1...`): it is not waited for and the second segment is read on its own.
- **What is waited for and what is shown are read separately** (4.2.2, `corpus/tcp_cases`, `corpus/http_cuts`, #88, #853). What is waited for goes by the
  first line only: it says whether the message is a request or a response and with which code. Every line up to the blank
  one is a header line for this purpose, a second start line and a line with no colon included, and the last
  `Content-Length` and any `Transfer-Encoding: chunked` among them count. The fields begin anew at every further start line
  and stop at a line with no colon. So `HTTP/1.1 200 OK`, `HTTP/1.1 304 NM`, blank line in one segment runs to the FIN (the first line has a
  body), and the other way round it is complete at the blank line. The rest of the segment behind the message is read by the last start line.
- **Values of `Content-Length`** (4.2.2, `LENGTH_CASES` in `gen_tcp_cases.py`, #88). A value the fields accept and that is below 2147483648 is waited
  for. Any other value counts as if the header were not there, unless a good value came before it: then a value that is no
  number (`5 5` is none here) means a body of 0 bytes (as does `-0`, alone too), one from 2147483648 on or down to -2147483648 and below is a body that never
  ends, and a negative one in between makes the packet malformed: it shows nothing, nothing is waited for and the next
  segment is read on its own. With n bytes behind the headers the values up to -2147483648 + n never end either (`HUGE_CASES`; n of 0, 1, 5 and 40
  with 200 values each, 4.2.2 and 4.6.4, #870).
- A chunked body waits for the last chunk (`0` and the trailer). With a `Content-Length` the body is waited for
  exactly; the length is then exact and bytes after it start a new message. A response without length runs to the
  FIN: the frame with the FIN completes it (a FIN that arrives when the headers were completed by a later segment and
  nothing followed does not).
- Observed on 4.2.2 (`corpus/tcp_cases`, #87): a request whose body is still missing (a `PUT` with `Content-Length: 400` and 100 bytes
  sent) is not yet the newest request: a `HEAD` before it still makes the next response bodyless. The request counts once its
  message is complete (the segments that finish its body).
- **Chunk size lines** (4.2.2, 4.4.7 and 4.6.4 alike; `SIZE_CASES` and `CHUNK_END_CASES` in `gen_tcp_cases.py`, about 100 size lines and
  100 ends of a body with a second response behind them, in one segment and in two, reassembly on and off; #88). Two readings of
  one line, `HTTP/1.1 200 OK`, `Transfer-Encoding: chunked`, blank line, `<size line>`, data:
  - *What is shown* takes the number C's `strtoll` reads in base 16: white space, a sign and `0x` may stand in front (` 6`, `+6`, `0x6`, `6g`
    and `6;a=b` are 6), no digits are 0 (`zz`, `0x`, `_6`, `- 6`), a number that does not fit a signed 64-bit one is the greatest or the
    least that does, and only the low 32 bits count (`100000006`, `7fffffff00000006` and `-fffffffa` are 6; `8000000000000006`,
    `ffffffff00000006` and `ffffffffffffffffff` are ffffffff; `-8000000000000006` and `-10000000000000006` are 0). A size above 0x80000000 (`-1`, `80000001`) makes the packet malformed. Data with a blank line in
    it tells 6 from 0: `a\r\n\r\nb`.
  - *What is waited for* takes only digits, with `0x` or not, at most 80000000, and behind them the end of the line, a space, a tab, a semicolon
    or a NUL. The missing data of `6`, `0x6`, `6 a` and `80000000` is waited for. Any other finished line (`+6`, ` 6`, `6g`, `zz`, `-0`, `100000006`,
    `80000001`) completes the message there, whatever the data says. A size line without its line end is waited for.
  - Two bytes after the data of a chunk are passed over, whatever they are: `5\r\nhelloXX0\r\n\r\n` and `5\nhello\n\n0\n\n` are read like the
    correct body, `5\r\nhello\n0\r\n\r\n` loses its `0`. Both are waited for.
  - An empty line in place of a size line completes the message. In front of the first chunk it takes the rest of the data. Behind a chunk the
    rest is read as a new message, which may have one CRLF in front: `5\r\nhello\r\n\r\n` and a response in one segment show both.
  - After the last chunk (`0`) one finished trailer line is enough, with no blank line; a blank line ends the body there; with nothing after
    `0\r\n` it waits.
- **Malformed ends** (`MALFORMED_CASES`, #88). A packet that tshark takes for malformed keeps the fields read so far, but the frame
  shows no `tcp.reassembled.*` and no `tcp.segments`, and nothing behind that point is read or waited for:
  - `0\r\n\r` at the end of a chunked body (a trailer line that is a lone CR): the message shows nothing at all, and the `\n` that
    follows completes nothing. The same for a finished trailer line without its LF (`0\r\nA: b\r`);
  - a chunk with missing data or a size that is too big, where nobody waits for it: behind a response to HEAD, in
    header lines with no start line, behind a size line that is not waited for (`+5\r\nab`), and without reassembly;
  - **4.2.2 only**: a last chunk with at most one byte behind its size line, in the same places: `2\r\nab\r\nzz\r\n`, `0\r\n\n`, and `0\r\n\r`
    behind HEAD. 4.4.7 and 4.6.4 show `tcp.reassembled.length` there. oxishark does so from `Compat::V44` on;
  - data that ends right behind the method or in a header line with no colon yet, where nobody waits for the rest.
- **A chunk of any size** (4.2.2, #810). One chunk of 300 KB, 5 MB and 60 MB in a response, and several chunks of more than 256 KiB in a row, are one
  message: `http.response.code`, `tcp.reassembled.length` and `tcp.segment.count` on the segment with the last chunk.
- Observed on 4.2.2 (`corpus/tcp_cases`, `bad_line_*`, `length_*`, #88): a header line with no colon does not stop tshark from reading the
  headers that follow it: a `Transfer-Encoding: chunked` line before or after it makes the body chunked (a missing chunk is waited for, `0\r\n\r\n`
  completes the request), a `Content-Length` before it counts unless another one follows it (the last one wins).
  Without a second one the body starts at the bad line for the fields, so nothing behind the message is read in that segment.
- Observed on 4.2.2 (`corpus/tcp_cases`, #87): header lines with no request or status line (`User-Agent: ...` with a `Content-Length`
  bigger than the data, in the first segment seen of a stream) do not start a reassembly, with or without a blank line in front;
  the following segments show no reassembly fields.
- A response to `HEAD` has no body whatever its `Content-Length`; the request a response belongs to is the newest
  one seen in the conversation (not the oldest), ignoring `NOTIFY`, `SUBSCRIBE` and `UNSUBSCRIBE`. The HEAD state lasts for **two** responses
  (`corpus/tcp_cases`, #86, #87; identical on 4.2.2, 4.4.19 and 4.6.10): after one `HEAD` request a response whose headers promise a
  body is complete at its headers twice; the third response is read with its body. A newer request (HEAD or not) restarts the
  count (a GET ends the state, a second HEAD sets two again, not four); ACKs in between do not count. Seen on
  `reasm_edge`-style pipelines: a response after two answered requests was read as another HEAD answer. A
  `Content-Length` on a 1xx, 204 or 304 response is honoured by the stage 0 scanner too, but never waited for.
  A response to HEAD with a `Content-Length` takes the bytes it promises when they are in the segment (nothing is waited for),
  so a second response in the same segment starts after them; with no length at all the rest of the segment belongs to it
  and a cut second response is never completed (`corpus/tcp_cases`, `head_reply_*`; found on `reasm_edge` frame 1052 of
  the #86 pipeline reproduction; 4.2.2, 4.4.19, 4.6.10). Not so for 1xx, 204 and 304, which keep ending at their headers.
  A `1xx` response in front of the answer leaves the HEAD to the next one: `100 Continue` and then two responses with a
  `Content-Length` are all complete at their headers, the one after them is not. Behind the first answer a `1xx` is one of the
  two (4.2.2, `HEAD_CASES`; other versions not looked at). A response to HEAD that says it is chunked is complete at its headers, and the
  chunks that follow in the same segment are its body; the message behind them is read.
- Port 80 and the heuristic: on port 80 any unterminated first line is waited for. Elsewhere tshark's heuristic must
  recognise the first segment; once it did the conversation is bound to HTTP and every later segment of it goes to
  the HTTP dissector, a partial first line included.
- **Lost, late and repeated segments** (issues #87, #88, #93, #349, #728; HTTP and DNS over TCP with reassembly on; 4.2.2, 4.4.7 and
  4.6.4, probes with one conversation per case, then thousands of random conversations; 313 of them are `LOSS_CASES` in
  `tools/corpus/gen_tcp_cases.py`, and what tshark shows for those is in `crates/oxishark-core/tests/golden/tcp_loss_*.txt`).
  **What a segment may do** follows from its analysis flag:

  | Flag | up to 4.4 | 4.6 |
  |---|---|---|
  | none, only "previous segment not captured" or "ACKed unseen segment" | read | read |
  | keep-alive | joins, not read | joins, not read |
  | retransmission | joins, not read | read if new, else joins |
  | out of order | joins, not read | read |
  | fast retransmission | read | read if new, else joins |
  | spurious retransmission | read if new, else joins | read if new, else joins |

  - *read*: it joins the message in the making, or starts one of its own.
  - *joins*: it is dissected only as part of a message in the making; what it completes is shown (`http.*` and `tcp.reassembled.*`),
    what stands behind the message in the segment is not. Alone it shows nothing.
  - *joins, not read*: with new bytes in order for a message that still waits for its headers or chunks it **completes** it, whatever
    the bytes hold; the frame shows `tcp.reassembled.*` and no `http.*`, and no length is learned from it.
  - *new*: no data at or behind its first byte was read before. So with the ACK captured in front of the data it acknowledges
    (`ACK 336`, then `HTTP/1.1 200 OK ...` with bytes 0 to 336), tshark calls the data a spurious retransmission and still reads it. Only
    what follows the end of the message in such a segment is lost. Up to 4.4 a segment out of order counts as read, a retransmission does not.
    A keep-alive in front of all data counts as read too (the byte in front of the first one, then `ACK 336` and the response: it shows
    nothing), and a segment cut short by the capture never does, nor one whose TCP header is wrong (a length of 12) or cut (28, with 26 bytes
    captured): a `GET` at the same place after it is flagged as a retransmission and on 4.6.4 shown (`edge_seed100.pcap` frame 124, #728).
  - A segment **cut short by the capture** (snaplen) and the **first fragment** of an IP datagram (`ip.defragment:FALSE`) are left out of
    the reassembly: they are read alone, as with reassembly off, also when they are repeats. Chunks are walked in a cut segment from 4.4 on.

  **Where a segment belongs.** The waiting message that begins last in front of the segment has it, or none does; the last message
  put together counts among them, and a segment that begins inside that one is looked at again from its end on.
  - At the very start of a waiting message, it joins only when it is longer than what the message is known to need: its whole length
    if that is known, or more than one byte more than is held. Otherwise it shows nothing and is not counted.
  - A segment after a hole starts a message of its own and the one in the making stays waiting: a later segment inside the first
    joins it, one past it joins the second.
  - "In front" goes by the relative sequence numbers, and the ones below 0 (a capture that starts in the middle, its first ACK ahead of data
    that comes later: the ACK sets the base) count as very large. So a message that begins below 0 is in front of no segment that begins at
    0 or above, and such a segment is read on its own (`ACK 30`, then a response in two segments of 50 bytes: it shows nothing).
    With `tcp.relative_sequence_numbers` or `tcp.analyze_sequence_numbers` off, the numbers in the packets are compared.
  - A message whose length is known but that has a hole: the bytes of a segment behind the end of it are read as the next message at
    once (unless the segment was sent again). Lost segments so hide one message, not the ones after it.

  **A repeat in the middle of a message that waits for its headers or chunks** is counted and listed. From then on the message is
  said to end one byte behind what is held, so **the next segment is counted and listed twice** (its first byte, and the rest) **and does
  not complete the message**, even when it holds the end; the segment after it does. A segment of one byte is not doubled. Nothing of this
  when only one segment is held, nor for a repeat of the first. A message of which the last piece is the doubled one is never shown.
  A keep-alive that repeats the last byte of what is held is such a repeat; for a body of known length repeats change nothing.

  **When the message behind the one just completed began in front of the current segment** (early data, or a doubled segment), no new
  reassembly begins: the old one goes on, the next segments show the messages in it anew, without `tcp.reassembled.*`, until the end of
  that next message is there. oxishark gives this up when more than 16 KiB are held.

  **FIN.** A response that runs to the FIN whose headers were completed by a later segment, with no new data after that one, does not
  end at the FIN. The layers of a message that a FIN ends come behind the reassembly's (`tcp.segments` in front of `http`), on 4.6 only when
  the FIN has no data of its own.
- **TLS on port 4556** (TCPCL's; #870): on 4.2.2 a ClientHello, its reply and application data show no `tls.*`, every segment is `tcpcl`'s. On 4.4.7 and
  4.6.4 the first segment is `tcpcl`'s and, unless it is text or a TCPCL header, the ones behind it are TLS (`tls.record.content_type` 23). oxishark leaves all
  of them to `tcpcl` there too.
- **Protocols whose messages start with a length of four bytes** (SAP on ports 3200 and 40000, Kerberos on 88; 21 payloads, 4.2.2, 4.4.7 and
  4.6.4): with reassembly on a first segment shorter than its first message shows no layer above `tcp`, so `GET /` on port 40000 shows nothing.
- **Channels of RPC over HTTP** (#856; 4.2.2 and 4.6.4): `RPC_IN_DATA` and `RPC_OUT_DATA` requests with a `Content-Length` of 131072 or more
  do not wait for their body, a `POST` with the same length does. `RPC_CONNECT` and `CCM_POST` are methods too.
- **`Transfer-Encoding` values** (#87; 4.2.2, 4.4.7 and 4.6.4; 25 values with and without `Content-Length`, one to three segments). What is
  shown and what is waited for go by different rules. The body is *shown* as chunked when an item of the comma-separated list starts with
  `chunked` in lower case (`gzip, chunked`, `chunkedx`; not `Chunked`). The reassembly *waits* for the last chunk when the value starts with
  `chunked` in any case, and otherwise for the `Content-Length` or the FIN. With any other `Transfer-Encoding` line the body that is shown
  takes the rest of the data, whatever `Content-Length` says: `identity` with a length of 3 in front of 10 bytes shows one message.
- **After a header line with no colon the reassembling dissector still waits for the blank line** (observed with synthetic
  captures, 4.2.2 and 4.6.10; without reassembly the line ends the headers at once, as above). `GET / HTTP/1.1\r\nHost: a\r\nbogus\r\n`
  in one segment is not complete; the segment that brings `\r\n` (or any line and then the blank line) completes it, and a request
  line after the bad line is just one more bad line. The header fields stop at the bad line (`http.host` after it is not
  shown) but a `Content-Length` after it is honoured for the length of the message: `POST` with `bogus`, `Host`, `Content-Length: 4`,
  the blank line and two body bytes waits for two more. A folded line (starting with a space or tab, no colon) behaves the same.
  What follows the end of the headers within the same segment is still not read as a message (the body starts at the bad line).
- **A response without a length and the FIN on the segment that holds its headers** (#349; 4.2.2 and 4.6.10): the message
  is whole at that frame. A segment with the headers (and any body) and the FIN is a message of one segment, so it shows
  `http.*` and no `tcp.reassembled.*`; when the headers are cut over two segments and the second carries the rest and the
  FIN, the second shows `http.*` with `tcp.reassembled.length` and `tcp.segment` of both. (A FIN in a separate empty segment
  after the headers is the rule above.) 66 cells of the 432 on `bigFlows.pcap` were such responses (`302` with
  `Connection: close`).
- Segments with holes are kept as ranges; a message completes when the ranges cover it.
- **FIN in a segment of a response with no length** (issues #557, #556; observed with tshark 4.2.2 on synthetic captures,
  `tools/corpus/gen_http_header.py`, and on a public capture; header lines ending in a bare LF behave like CRLF ones in all of
  them). A response with no `Content-Length` and no chunking runs to the FIN. If the segment that completes the headers
  carries the FIN, with or without body bytes, that segment ends the message: it shows `http.response.code` and
  `tcp.reassembled.length` / `tcp.segment.count` (2 segments for headers cut in two). A segment that holds the whole response
  and the FIN shows the fields and no reassembly. A FIN that carries data after the headers ended the message in an earlier
  segment of three still ends it. A FIN-only segment after the segment that completed the headers shows nothing.
- **Chunked bodies have no size limit** (issue #557, frame 21480 of the M57 capture
  `net-2009-11-16-13:08`, `Transfer-Encoding:  chunked` with two spaces, `Connection: keep-alive` and
  `Connection: Transfer-Encoding`): 200 segments, 273553 bytes, 30 chunks of up to 16 KiB were one message, reported by the
  200th segment (`http.response.code` 200, `tcp.reassembled.length` 273553, `tcp.segment.count` 200). The double space and the
  two `Connection` headers change nothing (synthetic captures with each variation match).
- **Spurious retransmissions and reassembly** (issue #556, same capture, frames 1301, 5124, ...): a segment the analysis
  calls a spurious retransmission (data that was acknowledged and is sent again) shows no `http.*` fields when TCP reassembly
  is on, also when it holds a whole message (`http.response.code`, `http.content_length` empty), unless the data is new or completes a
  message (see "Lost, late and repeated segments"). With reassembly off the
  same frame shows them on 4.2.2 and 4.4.19; **[4.6]** (4.6.4 and 4.6.10) shows none there either. Seen for responses and requests, in one segment or several, and in the middle of a message in the
  making.
- **A late segment** (4.2.2, 4.4.19 and 4.6.10; 4.0.17 shows nothing): a segment that starts inside a message that several
  segments made up and that is finished shows `tcp.reassembled_in`, the frame that completed the message, whether the
  analysis flags the segment or not and also without `-2`. One that starts with the first byte of the message shows it only
  when it goes past the end of the message. With `-2` a retransmission that goes past the end shows it only when a
  message that waits for more starts there; a segment that is also part of the next message shows both frames. The same for
  HTTP, DNS and TLS. oxishark knows the last finished message of each direction only: a segment that starts in an earlier
  one shows nothing. (`tools/oracle/tcp_reassembled_in.py`: every row of 103 captures in one pass; about 1 frame in 1,000
  of the damaged TLS conversations differs.)
- **A segment that overlaps the end of a finished message by one byte** (issue #202; identical on 4.2.2, 4.4.19 and 4.6.10; probe
  captures: a message of two or three segments, then a segment whose first byte is the last byte of the message). A message
  that was put together from several segments (cut headers, a body with `Content-Length`, a first line completed by the next
  segment) keeps its range. A later segment that starts inside that range and is not flagged by the sequence analysis (the
  analysis flags every overlap of two bytes or more, and the segment is then dropped as above) is one more segment of the
  message: it shows `tcp.reassembled_in` (the frame that completed the message), and its first byte, the overlapping one,
  is not read again. The bytes after it are read as the start of the next message. Example: frame 1 `? nbonlke a pdcp lhkcoil mklinl`
  (31 bytes, no line end), frame 2 `HTTP/1.x 301 Moved\r\nContent-Length: 0\r\n\r\n` (the two form one 72-byte
  message on port 80), frame 3 starts at the last byte of frame 2 and holds `POST /a HTTP/1.1\r\nContent-Length: 0\r\n\r\n`:
  tshark shows no `http.*` on frame 3, because what follows the overlapping byte is `OST /a HTTP/1.1...`, no request; with
  `X` in front of `POST` it shows `POST`. A message that fits one segment is not such a message: a one-byte overlap after it is
  read from the first byte on, as on a free port. The segment is not listed in `tcp.segment` of the message when its
  overlapping bytes differ from the ones already held (a conflicting overlap, also seen on a segment that is still joining
  the message: `tcp.segment.count` counts it, `tcp.segment` does not). Only the bytes held (headers, chunks) are compared:
  a conflicting overlap inside a `Content-Length` body is not noticed.
  Checked on `corpus/overlap` (`tools/corpus/gen_overlap.py`, 100% on 4.2.2 and 4.6.10 in `make oracle`; 4.4.19 agrees on the
  `http.*` and `tcp.*reassembled*`/`tcp.segment*` cells). A *flagged* segment (overlap of two bytes or more) that completes a message
  shows `http.*` on 4.6.10 and 4.6.4, on 4.2.2 and 4.4.19 it does not.
  A segment that starts with a line feed (a message cut between CR and LF, then repeated bytes) shows no `http.*`, whatever
  came before (#301).

**Bounds.** A message in the making holds its bytes only while its headers or chunks are incomplete (at most 256 KiB
per message, then it is given up and its segments show no `http.*`); a `Content-Length` or FIN-ended body and the data of
a chunk that is longer than that keep only
the offsets and the list of frame numbers (at most 65,536 listed, the count keeps going). All held bytes over all
conversations are limited by `Limits::max_reasm_bytes` (64 MiB, `OXISHARK_MAX_REASM_BYTES`, 0 = no bound): past it the
conversations seen longest ago are dropped. Numbers in `docs/benchmarks.md`.

**Known differences**: `tcp.reassembled_in` with `-R`, for segments of messages before the last finished one and for the cases listed above (#89); the rules for lost, late and repeated segments were not checked on 4.6.10, which is
taken to be like 4.6.4; `Transfer-Encoding: gzip, chunked` together with a `Content-Length` that ends inside a chunk (tshark: malformed,
no `tcp.reassembled.*`). 
A second chunked message that starts in the segment that ends a chunked one, when that one had taken more than one segment and at least
one whole chunk was passed before the last of them (4.2.2, 4.4.7 and 4.6.4, 120 pairs of chunk sizes and cuts): tshark begins its walk over
the second one's chunks too far behind, by as many bytes as the last chunk whose size line was there with the segment before stands behind the
start of the first body. For chunks of 3 and 2 bytes that is 8, for 10 and 10 it is 15, for a single one 0 (no difference). When that is behind
the data, the second message waits for the next segment, and both show there; when no size line is there, it is complete too early. oxishark
shows it where it ends. Example: segments `<head>3\r\naaa\r\n2\r\nbb\r\n0\r` and `\n\r\n<head>0\r\n\r\n`, where `<head>` is a status line
and `Transfer-Encoding: chunked`.

**A port of TLS's against a port of HTTP's** (4.2.2, 4.4.7 and 4.6.4 alike, reassembly on and off, #304). The lower port is asked first, but a
port of TLS's does not take text. `tshark -T fields -e http.request.method -e tls.handshake.type` on a client port of 443, 636, 993,
4433, 8443 ... (28 ports) against a server port of 80, 591, 1900, 2869, 3128, 5985, 8080, 8088 ... (12 ports), one segment each way of a TLS handshake,
a cut TLS header, binary junk, text or HTTP: 443 to 8080 shows the TLS handshake and also `GET`; 443 to 80 shows `GET` and no TLS, as 80 is
the lower one. Such a pair is rare on the wire but is what a tunnel to 443 has when the proxy on 8080 speaks first.

**Text in front of which TLS waited** (4.2.2, 4.4.7 and 4.6.4, ports 443 and 993, `TEXT_CASES` in `gen_tcp_cases.py`, #870). On a port of TLS's a
first segment of 1 to 4 bytes is held, whatever it says. When the next segment makes it text, the heuristic for HTTP looks at all bytes from the
first one on: `G`, then `ET /a HTTP/1.1\r\nHost: h\r\n\r\n` shows `http.request.method` GET, `tcp.reassembled.length` 28 and both segments
on the second frame, and the conversation is HTTP's from then on. A request that goes on (`GE`, `T /a HTTP/1.1\r\nHo`, `st: h\r\n\r\n`) shows nothing on the second
frame and three segments on the third. Text with no such first line is `data`. On 8443 nothing is held: `GE` is `data`.

### CONNECT tunnels (#304)

Observed on tshark 4.2.2, 4.4.7 and 4.6.4; 4.4.7 does what 4.2.2 does, and 4.6.4 differs where **[4.6]** says so. (4.6.10 was not at hand;
oxishark follows 4.6.4 for all of 4.6.) The cases are `CONNECT_CASES` in
`tools/corpus/gen_tcp_cases.py` and the random `connect_seed*` captures of `tools/corpus/gen_http_cuts.py` (`corpus/http_cuts`), compared with
reassembly on and off. The proxy ports tried are 80, 443, 3128, 8080 and free ones; everything below holds for all of them unless noted.

**The reply.** When the newest request is a `CONNECT`, a response with a `2xx` code is complete at its headers, whatever they
promise: `CONNECT h:443 HTTP/1.1` and then `HTTP/1.1 200 OK`, blank line shows `http.response.code` 200 on the reply (with no rule
like this the message, which has no length, would run to the FIN). Like HEAD this holds for two responses, and `NOTIFY` in between does
not count. Any other code (`403`, `407`) has a body and waits for it as usual. A newer request, `GET` or `HEAD`, ends the state.

**Which reply opens the tunnel.** Only code 200 (**[4.6]** any `2xx` code: 201, 202, 204, 205, 206, 226 and 299 tried), and only as the last final response of its segment; a `100` in front of
it changes nothing, and a request line behind it in the same segment leaves the conversation HTTP. After any other code (up to 4.4 also `201`, `204`, `299`) the conversation stays HTTP: a `407`, a new `CONNECT` with credentials and its
200 on the same connection open the tunnel at the second reply. What follows the headers of the 200 in the same segment is
the reply's body as long as it promises none (`http:data`). From the next segment on, in both directions, the payload is in the tunnel.

**The port.** What reads the tunnel goes by the port in the URI of the `CONNECT`, the digits behind the *first* colon: `h:443` is 443;
`h:x`, `[::1]:443` and `http://h:443` count as 0. With no colon at all (`CONNECT h HTTP/1.1`) nothing reads the segments, and they
are not even `http` in `-z io,phs`.

**Who reads the payload.**
- Up to 4.4, a port of HTTP's (80, 8080, 3128 ...): nobody. A `GET` in a tunnel to port 80 shows no fields, `frame.protocols` ends in `http:data`.
- Any other port: the payload is dissected like a TCP segment between that port and the source port of the first segment in the
  tunnel, a conversation of its own: the lower port first, then the higher one, then the heuristics. So `h:443` shows `tls.*`, `h:22` is
  SSH, `h:53` DNS, and on a free port (`h:31001`) TLS and HTTP are found by their heuristics. The chain in `-z io,phs` is that of the inner dissector
  below `http` (`eth:ip:tcp:http:tls`).
- The *source port of the first segment* matters when the server speaks first: with a proxy on port 80 and `h:443` the ports are 80 and 443,
  the lower one is HTTP's, and the TLS in the tunnel is not shown at all. With a proxy on 8080 it is (443 is lower).
  Retransmissions and empty segments are not such a first segment.
- Up to 4.4, HTTP found by the heuristic shows the message of that segment, and every later segment of the tunnel is `data`. A request cut
  in two shows only `tcp.reassembled.*` on the second one. If the client speaks first and the port in the URI is the proxy's own port, everything
  is `data` once the conversation outside went to HTTP by the heuristic.
- **[4.6]** HTTP in a tunnel is read like any other HTTP: every message, on ports 80 and 8080, on the proxy's own port and
  on free ones, also when it is cut into several segments (`eth:ethertype:ip:tcp:http:http`).
- A `CONNECT` that is read inside a tunnel and granted opens a tunnel in the tunnel (**[4.6]** everywhere, up to 4.4 only where HTTP in
  the tunnel is read at all, which takes a server that speaks first). Its segments are those of one more conversation, with the same rules.
- **Circles.** To the host and port of a tunnel the segment came through already (`CONNECT h:31001` and in it `CONNECT h:31001`) 4.6.4
  goes in circles until its limit of 500 layers and prints "Dissector bug, protocol HTTP"; the segments show nothing, and `-z follow,tcp` leaves some of their bytes out. What is compared is
  the text in front of the first colon and the number behind it: `h:31001` and `h:031001` are the same, `x` is 0 (`h:x`, `h:0`),
  bytes above 0x7f are all alike; `h:31001` in `i:31001`, `H:31001`, `h:31002` or `h:65536` in `h:0` are tunnels like any other
  (proxy on 8080, `CONNECT p2:8080`, `CONNECT p3:8080`, `CONNECT www:443`, each with its 200, then TLS: every TLS record shows). The port of
  the other end counts too, so there are no circles when the server speaks first in one of the two and the client in the other.
  oxishark shows nothing in circles and more than 16 tunnels deep.
- A 200 that is sent again after data went through the tunnel changes nothing (with reassembly off 4.2.2 and 4.4.7 dissect it, and on a free port
  its heuristic can take the conversation inside: TLS is not shown any more).

**Reassembly.** TLS records cut over several segments of the tunnel are put together as outside (`tcp.reassembled.*`), and a segment that
arrives before the reply was seen is read as HTTP: a TLS record there shows nothing and is not read again later.

`--export-objects` follows the same rules: HTTP in a tunnel is a file only where its fields are shown, and the `CONNECT` and its
200 have none. `-z follow,http` is not supported by oxishark.

Not modelled: protocols that put segments together themselves (SMTP, IRC, DNS over TCP) inside a tunnel; and two cases of a server that
speaks first. A tunnel is known to tshark by the host and port in the URI and the port at the other end, which is then the proxy's: two TCP
connections to one proxy with a tunnel to the same `h:31001` share what is known of it, a tunnel opened inside it included. And when the server speaks first in a tunnel and in the one inside it,
some segments show other fields (4.2.2, 4.4.7 and 4.6.4: `h:443` inside `h:443`, proxy on 8080, shows TLS; oxishark nothing).

### The URI on a response (#64)

Observed on tshark 4.0.17, 4.2.2, 4.2.6 (none of this), 4.4.19, 4.6.4 (as CI has it, unpacked from the Ubuntu packages) and 4.6.10 (all
three the same). From 4.4 on a response frame has an `http.request.uri` of its own, the URI of the request it answers; the field is
not in the bytes of the frame. It comes from state that the conversation keeps, so it does not depend on what the frame shows of
the request, and a plan that leaves out the request's frame needs it all the same. `oxishark` (`Conv::show_uris`, `OXISHARK_COMPAT`
4.4 or later) notes the request and status lines of each frame as events, independent of the field plan, and matches them in the order of the frames:

- One slot for each conversation, not for each direction: a request sets it (`GET /a`, `GET /b` leaves `/b`; a request sent by the
  server side takes the place of one sent by the client side), and a response shows the slot at the end of its fields. A final response
  (any code from 200 on) uses it up: `GET /a`, 200, 200 shows `/a` on the first only. A `1xx` response shows it and leaves it for
  the next one (`100` then `200` show `/a` both), as does a response with no code (`HTTP/1.1 ` and nothing else). A response with no request
  in the conversation shows nothing. `HEAD` and `CONNECT` are requests like the others (the `200` of `CONNECT h:443` shows `h:443`).
- `NOTIFY`, `SUBSCRIBE` and `UNSUBSCRIBE` are not requests that a response takes (`GET /a`, `NOTIFY /n`, 200 shows `/a`), except behind
  another request, or a response that took one, in the same frame: then they take the place of that request (as in the object
  names, `docs/tshark-behaviour.md`, "Export objects").
- Inside a frame the messages go one after the other, and the URI of a request in the frame is the field of the request, in the order
  of the messages: `GET /b` and a `200` in one segment show `/b|/b`; a `200` and `GET /c` after `GET /a` show `/a|/c`; three
  responses in one segment after three requests show the URI once, on the first.
- When the field appears. The request counts from its line on, even with the headers cut (without reassembly `GET /a HTTP/` is a
  request, which a response later takes). A response shows the URI only when its headers are complete (`http.response` is
  set): one cut inside a line (`HTTP/1.1 200 OK\r\nCont`) shows the code and no URI, but it takes the request all the same, so
  the response behind it shows nothing either; one that ends at the end of a line (`Transfer-Encoding: chunked\r\n`) shows it.
  With reassembly everything happens at the frame that completes the message: a response in two segments shows the URI on the
  second, a request in two segments takes the slot at the second, and a message that is never completed does nothing.
- A segment that the analysis drops (a retransmission) is not read, so it neither sets nor uses the slot. In a tunnel opened by
  `CONNECT` (**[4.6]**, which reads HTTP in it) the segments inside have a conversation, and a slot, of their own.
- Up to 4.2 nothing of this (`oxishark` gives no URI on a response for `Compat::V40` and `Compat::V42`). `http.request_in` and
  `http.time` come with it in tshark; they are not supported here.

The oracle used to drop these URIs from the reference (`drop_copied_uris`); it compares them now, on all versions.
Cases: `URI_CASES` in `tools/corpus/gen_tcp_cases.py`, `crates/oxishark-core/tests/http_request_uri.rs`.

### The parts of a request URI (#1241)

Observed on tshark 4.0.17, 4.2.6, 4.4.19 and 4.6.10 with `corpus/http_header` (the `uri_*` streams of `tools/corpus/gen_http_header.py`), every printable ASCII byte as separator, and single requests; `request_uri_parts_follow_tshark` in `crates/oxishark-core/tests/tshark_rules.rs`. Only a request has these fields; the response that shows the URI of its request (4.4 on) does not show them.

- The URI is cut at its first `?`: `http.request.uri.path` is what is in front of it (it may be empty: `?x=1`) and `http.request.uri.query` what is behind it (it may be empty: `/a?`); a `#` is no separator, the fragment stays in the query. Without a `?` there is no path and no query.
- Separators are `! $ & ' ( ) * + , ;` (not `=`, not `%3B`). A part of the path (`http.request.uri.path.segment`, 4.2 on) or of the query (`http.request.uri.query.parameter`) ends at the first separator behind its first byte, so `&a` is one part and `a&&b` is `a` and `&b`; an empty rest is no part (`a&` is `a`).
- With no `?` the path is shown only when it has a separator, and then it is the whole URI (`/a;b` gives the path `/a;b` and the segments `/a`, `b`); a path with no separator and no `?` gives nothing. With a `?` the segments are shown when the path has a separator. A query with no separator has its whole text as its only parameter, except that an empty query has none.
- **[4.0]** There are no segments; the path and the query need a query with something in it (`/a?` gives nothing); the parameters are cut at every `&` and only there, and the empty ones are dropped.


Known gap on 4.0.17 (found in the review of #1568). The new header and URI fields show up in a
few cells of the 4.0.17 comparison that did not differ before: 4 cells of the `tcp_cases`
reassembly captures (the spurious retransmission case) and 7 of the generated `http` stage0
captures. The generated 4.0.17 mismatches went from 418 to 487 cells (not frames: the frames went
from 142 to 145). Of the 69 extra cells about 62 are in rows that already differed, and only 7 are
new-field-only cells. These counts are the reviewer's, not tshark observations. A response that a
FIN ends (#1570) is one such case; the rest was not investigated.

### The full request URI (#1241)

Observed on tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10 with `tools/oracle/full_uri.py` (random conversations of requests and
replies, reassembly on and off) and with single requests of every method. `http.request.full_uri` is not in the bytes of the frame:

- It is `http://`, the value of the `Host` header and the URI, with nothing put between them: `GET x` with `Host: h` shows
  `http://hx`, `OPTIONS *` shows `http://h*`, `Host:` with no value shows `http:///`. Of several `Host` headers the last one
  counts, without the blanks around it (`http.host` keeps those behind it).
- A URI that starts with `http://` or `https://`, in upper or lower case, is the value as it is, and so is the URI of `CONNECT`.
- A request with no `Host` has no such field, whatever its URI. Nor has one whose headers are cut in front of a colon
  (`Host: h\r\nCont`); one cut in a value has it (`Host: h`).
- A start line among the headers of another (see "Length and coding in front of a later start line") keeps the `Host` in front of it.
  When the data ends in the method of that line, 4.0 shows the field and later releases do not.
- **[4.4, 4.6]** `NOTIFY`, `SUBSCRIBE` and `UNSUBSCRIBE` do not have the field; 4.0 and 4.2 show it for them too.
- **[4.4, 4.6]** A response has it next to the `http.request.uri` above, from the same request. A `NOTIFY` that takes the place of a
  request in the same frame brings its own full URI, or leaves the one of that request when it has no `Host`.
- 4.0 writes the bytes of the host as they are, later releases U+FFFD for each byte above 0x7f (as in `http.host`). `oxishark`
  writes U+FFFD for what is no UTF-8 on all of them.

### Length and coding in front of a later start line (#1035)

A header section may hold several start lines (`HTTP/1.1 200 OK`, `Content-Length: 4`, `HTTP/1.1 200 OK`, a blank line).
The `Content-Length` and `Transfer-Encoding` lines in front of the last start line count for the last message too, on 4.2.2,
4.4.19 and 4.6.4 alike (observed with the probes of `CARRY_CASES` in `tools/corpus/gen_tcp_cases.py`, reassembly on and off):

- `200`, `Content-Length: 4`, `200`, blank line, `abcd`: the body is 4 bytes, and what follows is the next message. The code
  of the last start line does not matter: with `304` or `100` as the last line the body is the 4 bytes as well.
- `200`, `Transfer-Encoding: chunked`, `200`, blank line, `2\r\nab\r\n0\r\n\r\n`: the body is chunked, so the export is `ab`;
  with `304` in front and a chunk that is cut the frame is malformed and has no object; with `304` as the last line there is no
  body to read.
- A `Content-Length` of the last message itself replaces one in front of it (a bad value cancels a good one, as within one
  message; observed on 4.2.2, 4.2.6, 4.4.19, 4.6.4 and 4.6.10, case `Content-Length: x` in `CARRY_SHAPES`), and a coding is
  chunked once any line said it.
- The same cases with the body delivered in later segments (split at the end of the header section, inside the first chunk
  header, and in two or more pieces) are in the corpus too. A first start line that has no body (`304`) does not make the
  reassembly wait for chunks, so a headers-only segment ending in `304`, `Transfer-Encoding: chunked`, `200`, blank line
  exports no (empty) object, and the data that follows is read on its own.
- A carried chunked coding needs a complete chunk size line behind the headers (observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10):
  with the first segment ending in `3` (1 byte of the size line) the later data gives one object, `ab` plus the next message;
  with `3\r` (2 bytes) there is no object at all.

### Object names after a response cut inside a line (#1036)

On 4.6 (4.6.4 and 4.6.10) a response whose headers end inside a line takes the request of its conversation without showing it,
the rule of `http.request.uri` (#64): a segment the capture cut inside a header line is such a response. The response that
follows has no request, so its object is named after its frame (`object11`, and `object11(1)` for a second one in the same
frame). 4.2.2 and 4.4.19 name the same data after the request or the frame of the other message
(`tools/corpus/gen_tcp_cases.py`, the loss cases with a segment cut at 20 bytes; the names are compared by
`tools/oracle/export_objects.py`).
The cut response ends its frame: a whole response in front of it in the same frame (the capture cut the second one 20 or 25
bytes in, with or without the rest in a later segment, one or two requests before) is named after the request as usual, on
every version.

## Export objects: `--export-objects http,<dir>` (#50)

Observed with tshark 4.2.2 (`tshark -r f.pcap -q --export-objects http,<dir>`), and identical on 4.4.7, 4.6.4 and
4.6.10 except where said; the cases are in
`crates/oxishark-cli/tests/data/http_objects.pcap` (`tools/corpus/gen_http_objects.py`), and what tshark writes for
them and for the repository captures is recorded in `crates/oxishark-cli/tests/data/export_objects.txt`
(`tools/oracle/export_objects.py --write-expected`; `make oracle` compares both tools directly). The code is
`crates/oxishark-core/src/objects.rs` (messages) and `objects/names.rs` (file names), shared by the CLI and the web.

**What becomes a file.** Every HTTP message with a body, in the frame where the message ends (after TCP
reassembly), in that order; requests with a body (a POST) too. Not a file: an empty body (`Content-Length: 0`), a
response to HEAD and a `1xx`, `204` or `304` response with no bytes after the headers, a message that never completes
(a lost segment, the end of the capture, a body to the end of the connection that ends with a RST instead of a FIN).
A chunked body is a file even when it holds no data (an empty file: `0\r\n\r\n`, or a size line with no hex digits), except one whose
first size line is empty (`\r\n0\r\n\r\n`, a bare `\r\n`): that is no file at all, whatever follows, in every shape of segments tried (#957;
4.2.2 and 4.6.4). The chunks that are all there are the body when the data of the last one is there but not the two bytes behind it
(`+1\r\na` and `+3\r\nab\r\n`, which is `ab\r`; sizes that the reassembly does not wait for, as in "Chunk size lines": the packet is malformed and the
file is written all the same); when the data itself is not all there (`+3\r\nab`) there is no file (#957).
Data that starts no message (shown as `Continuation`) is a file of its own when, after one CRLF if it starts with one,
its first byte is printable ASCII (`0x20` to `0x7e`): `JUNK\r\n`, `FOO /x HTTP/1.1` and ` x` are, `\tTAB`, `\x7f`,
`\x01`, `\x80` and a bare LF in front are not. Data cut short in front of a complete line is held, as for the fields,
so it joins the next segment. The HTTP/2 connection preface is such a file too. Messages are found exactly as for the
HTTP fields with reassembly on (same rules, `http::extent`), including flagged segments: a retransmission, an
out-of-order segment or a keep-alive that completes a message puts it together without reading it (no file), except a
spurious retransmission, which is read. HTTP over UDP (SSDP, port 1900) is read one datagram at a time; a datagram
the capture cut short gives nothing.

**Bodies.** The chunked transfer coding is undone (sizes as in "Chunk size lines" above; extensions
and trailers are dropped). `Content-Encoding` `gzip`, `x-gzip` (the first member only, anything after it ignored, a
missing trailer is fine), `deflate` (zlib-wrapped or raw), `br` and `identity` are undone, compared without case
against the value as sent (`gzip ` with a trailing space is unknown). A stream cut short gives what it decoded so far
(none: no file); a broken stream, an empty body with a coding, an unknown or empty coding and lists such as
`gzip, br` give no file. `zstd` gives no file on 4.2.2 and 4.4.7; 4.6.4 and 4.6.10 undo it, all or nothing: a body
of whole frames (any case of `zstd`, frames one after another concatenated, skippable frames skipped, an empty body
or a frame of nothing is an empty file, even when chunked) is written, while a frame cut anywhere (also after a
complete block, or in its checksum), a wrong checksum, bytes after the last frame or garbage give no file. oxishark
also writes no file for a body that would decode to more than 256 MiB (a guard; not observed in tshark).

**Names.** A request's own URI names its body; a response is named after the newest request of its conversation
that no response took yet (one request answers one response: with pipelined requests the first response takes the
last request and the others have none). A `1xx` response takes no request; `NOTIFY`, `SUBSCRIBE` and `UNSUBSCRIBE`
are not tracked (their responses have no request and their own bodies are named as if they had none), but behind a
response in the same frame that answers no request their own URI names their body, and behind such a `1xx` response the next
response too (`100 Continue` and `NOTIFY /told`, then `200 OK`: `told`, `told(1)`; #870). Continuation
data and header lines with no request or status line take the request of an earlier message in the same frame, if
any. The name is the last component of the URI as `basename` gives it: trailing slashes dropped, a URI of slashes
only is `/`, the query is not treated apart (`/a/b/` gives `b`, `/c.txt?x=1&y=/z` gives `z`, `/q?name=1` gives
`q?name=1`, `http://h.example` gives `h.example`). With no request the name is `object<frame>`, plus `.` and the
media type of a `Content-Type` (lowercased, cut at `;`, trimmed: `object14.text%2fhtml`). Then every byte below 0x20
and each of `/ \ : * ? " < > |` becomes `%xx` (lowercase hex; `%` itself and DEL stay), every byte above 0x7f becomes
U+FFFD (three bytes each, so `ï` gives two), and the name is cut to 255 bytes keeping the part from the last dot (an
extension of 255 bytes or more counts as part of the name); the cut may split a U+FFFD. A name that exists in the
directory, including `.` and `..` and files that were there before, gets `(1)`, `(2)`, ... before its last dot
(`big(1).html`, `a.tar(1).gz`, `(1).hidden`, `.(1).` for `..`), the name before the counter cut so that the whole stays
within 255 bytes. So nothing is ever written outside the directory. The numbers end at `(999)`: every later object of the name is
written over that file, with no message and exit code 0 (4.2.2, 4.4.7 and 4.6.4, 1005 requests with a body for `/a.txt`: 1000 files,
the last holds the last body). tshark does that to a file that was there before the run, too; oxishark leaves such a file as it is, and
says at the end how many objects it did not write.

**Conversations.** After a `CONNECT` and a `200` the conversation is a tunnel (see "CONNECT tunnels" above for which HTTP in it is
read); after a `101` with `Upgrade` or the HTTP/2 preface nothing is HTTP any more. A response to HEAD that says it is chunked has
no body for the reassembly, but tshark walks chunks in the bytes after it: when they end in a chunk of size 0 they
are its body (a file, empty with `JUNK\r\n` after it) and are used up; when a size line or a chunk runs past the
segment, the packet is malformed and nothing more in it is read.

**Command line.** The directory is created with its parents (also when no object is found, and only once the capture
is open); a path that is a file or an empty path is reported as `Failed to create export objects output directory
"<dir>": Not a directory` (`Invalid argument`) and the exit code stays 0. `-Y` does not change what is exported, `-c`
does. The type is everything before the first comma (only lowercase `http` here; tshark also has `dicom`, `ftp-data`,
`imf`, `smb`, `tftp`); a value with no comma or an unknown type lists the types, and a second `--export-objects` for
the same type is an error (exit 1).

**Two message boundaries fixed on the way (#717), fields included:** a `1xx`, `204` or `304` response that says it
is chunked has no body (the next message starts after its headers); a response to HEAD with one of those codes and a
`Content-Length` takes the bytes the length promises.

**Which messages are put together** follows the HTTP fields, lost, late and repeated segments included (the export uses the same
reassembly, `reasm::feed`). Also observed (4.2.2, 4.4.7 and 4.6.4, #87):
- a `Transfer-Encoding` that names a compression (`gzip`, `x-gzip`, `deflate`, `compress`, `x-compress` at the start of a list item, lower
  case, with no `identity` in front of it) makes the message no file, whatever its body holds;
- a `NOTIFY`, `SUBSCRIBE` or `UNSUBSCRIBE` behind another request in the same frame takes its place: the reply to the first is named after it;
- several start lines in one header section (#855; 4.2.2, 4.4.7 and 4.6.4, reassembly on and off): the headers and the body belong to the last
  one, but the lines in front of it take their turn in the request matching in the frame, one after the other, as messages with no body.
  `GET /a`, then `HTTP/1.1 200 OK` with a body, names the file `a`; `GET /a`, `GET /b`, `200 OK`: `b`; `GET /a`, `200 OK`, `304 Not Modified`: no
  request is left for the last reply (`object<frame>`); `GET /a`, `100 Continue`, `200 OK`: `a`; a `NOTIFY /n` in front of the status line
  names the file `n`; the reverse order, `200 OK` then `GET /x` with the body, names it `x` (`start_lines` in `gen_http_objects.py`, scenario `sl-reverse`);
- header lines with no start line are no file, nor is a last line of them that is cut short, nor a single byte that starts no message;
- a segment cut short by the capture is read by itself; it gives a file when the headers in it are whole and it does not end inside a
  chunk; on 4.2 a chunked message in it is none.

**Bodies that end the packet** (#719; 4.2.2, 4.4.7 and 4.6.4 alike, reassembly on and off; `BODY_CASES` in `gen_tcp_cases.py`; every length of a valid file, a
second request behind the body). The body goes to a dissector, by its `Content-Type` and, where none takes it, by its first bytes. When that one takes the
packet for malformed, the message keeps its fields and its file, but nothing behind it in the segment is read, and no `tcp.reassembled.*` is shown on a frame that
completes it. The next segment is read as usual.
- PNG (starts with the signature, 20 bytes or more): when a chunk is not all there, one byte behind the last chunk included, or is shorter than its type
  needs: `IHDR` 13, `tIME` 7, `pHYs` 9, `sRGB` 1, `gAMA` 4, `cHRM` 32 (24 types tried with 0 to 39 bytes). With no type, `image/*` (`image/jpeg` too) and types no dissector has.
  Not with `text/plain`, `application/json`, `application/octet-stream`, `multipart/*`, `audio/mpeg` and others whose dissector takes any body, nor with a
  `Content-Encoding` other than `identity`.
- XML (`text/xml`, `application/xml`, `image/svg+xml` and some 160 more types): a body of exactly one byte, whatever it is.
- GIF (starts with `GIF87a` or `GIF89a`, case matters, 20 bytes or more; `GIF88a`, `GIF89b`, `gif89a` are no GIFs; same types as the PNG): a body that ends
  inside a block. Cut at every length, a valid file is read only when it ends at the start of a block: the end of the screen descriptor with its global palette
  (not inside the palette), of an extension with all its sub-blocks, of an image (descriptor, local palette, code size byte, sub-blocks up to the one with length 0) or the whole
  file. A byte that starts no block (`\x00`, `\x99`) is skipped; the trailer `;` ends the file, nothing behind it is looked at; a sub-block length that runs past the end is cut.
  Lengths below 20 are never cut (4.2.2, 4.4.19 and 4.6.4 alike; `GIFS` in `gen_tcp_cases.py`).
- Also seen when the file is cut, not done in oxishark: JPEG (from 20 bytes on, by type or first bytes), and by their type only MP4, TIFF and MP3 and, on 4.6.4, WAV.
  What was seen of JPEG (4.2.2, a valid file cut at every length, `FFD8`, `FFE0` JFIF, DQT, SOF, DHT, SOS, data, `FFD9`): with an `APP0` or `APP1` segment first, a
  cut is read only at the end of a segment or inside the data of the scan up to the last byte before an `FF`; a lone `FF` at the end, or a cut inside a segment, ends the packet;
  non-`FF` bytes between segments are skipped; `FF00` and `FFD0` to `FFD7` in the data do not end it; the length of a segment below 2 ends the packet; what follows `FFD9`
  is not looked at. With a `COM` or `DQT` segment first none of it happens (a cut never ends the packet), which was not explained further.
- Never: JSON, HTML, plain text, `multipart/form-data`, `application/x-www-form-urlencoded`, PDF, ZIP, gzip, ELF.

**Known differences** (each its own issue): cut or broken JPEG, MP4, TIFF, MP3 and WAV files, a broken PNG whose body is not in the segment that ends its headers, and one with
an `application/*` type unknown to tshark (#719); a size line that is no number at the start of a chunked body. On the repository captures and the cases
above the files are identical, and on the seeded corpora of `gen_reasm.py` (one of 7,000 files differs), `gen_overlap.py`, `gen_detect.py`
and `gen_http_header.py` too; the differences looked at on `gen_http.py` and `gen_http_zeek.py --random` are odd requests and cases of
those issues.

## Application protocol detection (issue #32)

Which dissector gets a TCP segment or a UDP datagram when the ports alone do not say. Everything here was found with the oracle on
the corpus `corpus/detect` (`tools/corpus/gen_detect.py`, made by `make corpus`, 100% on 4.2.2 and 4.6.10 without TCP reassembly, 100%
with it on the two seeds `make oracle` uses) and with probe captures that vary one thing at a time.

- **Order** (TCP like UDP): the lower port is tried first, then the higher one; a port that has a dissector decides, the other port is
  not looked at. Only when neither port is owned does a heuristic look at the data. Ports of HTTP: see above; 53 and 5353 are DNS; a port of
  a dissector we do not have (`OTHER_PORTS` in `http.rs`, found by `tools/oracle/scan_tcp.py`, about 280 ports) gives nothing, not even to
  HTTP on the other port. Examples: 6034 (X11) with 8080: nothing; 80 with 6034: HTTP; 22 with 80: nothing.
- **The table depends on the release and on the role of the port** (scan of all 65535 ports, as source and destination, on 4.2.2, 4.4.19,
  4.6.10): **[4.6]** also owns 502, 4059, 8600, 9042, 10809; **[4.4, 4.6]** also 2905, 3300, 6566; **[4.2, 4.4]** also 925, 4420, 8009;
  **[4.2]** also 29418; 1755 only as the source port. Not verified: 4.0.17 and 4.6.0 to 4.6.9 (4.6.10 is assumed).
- **The HTTP heuristic** needs no method. The first line of the segment (up to the first CR or LF; a CR that is the last byte does
  not count, the line must be terminated) is taken when it ends in `HTTP/1.` and one more character (any case, anything before it, but
  more than just that), or starts with `HTTP/1.` (any case). `FETCH /p HTTP/1.1`, `get / http/1.1`, `X HTTP/1.0`, `AHTTP/1.9` and
  `http/1.1 200 OK` match; `HTTP/1.1` alone, `GET / HTTP/2.0`, `GET / HTTP/1.11` and `ICY 200 OK` do not. Behind an empty first line
  (`\r\n...`) it is the end of the *segment* that counts: it matches when its last 8 bytes are `HTTP/1.` and one more character, so
  `\r\nPOST /b HTTP/1.1` is taken and the same with its CRLF is not (4.2.2, #854). Whether
  the match leads to HTTP fields is the dissector's business (an unknown method gives none), but **the conversation is bound anyway**.
- **A bound conversation**: every later segment of it goes to HTTP, whatever it looks like, so a segment of header lines only
  (`Host: a`, no request line) gives `http.host`. This holds with TCP reassembly off too (`Flows` keeps it; `oxishark table` without
  flows does not). With reassembly on, a segment whose first byte is not printable ASCII (below 0x20, 0x7f and up) and has no line end is
  not held back for the next segment; printable text is.
- **Where HTTP ends in a conversation** (tshark hands it to another dissector, so no more `http.*` for the rest of it):
  - an HTTP/2 connection preface: **[4.2]** all 24 bytes `PRI * HTTP/2.0 CRLF CRLF SM CRLF CRLF` at the start of a segment (after one blank
    line) or right after a message; **[4.4, 4.6]** only the first line `PRI * HTTP/2.0` and a CRLF, and the whole preface at the start of a
    segment on any free port as well (4.2: not). In a segment with a request in front, the preface after the request counts too;
  - a `101` response with an `Upgrade` header (the last one of the message, name in any case, no space before the colon, non-empty value):
    `h2c` goes to HTTP/2, `websocket` to WebSocket, any other value to nothing. A `101` without it, or another code with it, changes nothing.
  The segment that carries the preface or the `101` itself keeps its own fields.
  With reassembly the messages decide, not the segments (4.2.2, 4.4.7 and 4.6.4, ports 80 and 5001, `SWITCH_CASES` in `gen_tcp_cases.py`, #890):
  - a `101` cut in two ends HTTP when its second half comes, `POST /b` behind it shows nothing;
  - the preface or a `101` further inside a body changes nothing, also at the start of a segment (`Content-Length: 30`, 5 bytes, then the
    preface and one byte: the next `POST` is shown);
  - a second response behind the `101` in its segment is not read (with reassembly on and off);
  - with reassembly on a `101` behind a chunked message in the same data (one segment, or put together from several) changes nothing: `200` chunked,
    `101`, `200` in one segment show all three codes, and the next `GET` is shown. With it off the `101` ends HTTP and the second `200` is not read.
    A message with a `Content-Length` in front does not have this effect;
  - the preface shows `http` only when a message was read before it: as the first data on port 80, or behind only a `NOTIFY` or header lines, it shows none.
- **A body that starts with the HTTP/2 preface** ends HTTP too (from 4.4 on the first line of the preface is enough here as well), however the body ends: a
  `Content-Length` (`POST`, `Content-Length: 24`, the preface in a segment of its own or cut anywhere: the next `GET` shows nothing), chunks of any size,
  the end of the data (`NOTIFY`, header lines with no start line, with reassembly off also a `200` with no length), the FIN, a reply to `HEAD`, a `304`. What is behind
  the body in the same segment is still read, but not when several segments were put together for a body with a `Content-Length`. Not when
  - a dissector takes the body by its `Content-Type`: `application/json`, `text/plain`, `application/octet-stream`, `multipart/...` and 300 more leave HTTP as it is.
    Found by sending the preface as the body of a `NOTIFY` and of a `POST` with each of 422 types (those that `tshark -G decodes` lists and some 60 others); both
    bodies always agree. The types are in `crates/oxishark-core/src/media_types.txt`, the ten that differ between releases in `Media::of`. Among those that do not take it are
    `image/*`, `video/*` but `video/mp2t`, and every type that is not in the list (`foo/bar`, `application/pdf`, `application/problem+foo`). The type ends at a semicolon
    or a space, in any case; `application/json, text/foo` is a type of its own; the last of several headers counts;
  - there is a `Content-Encoding` other than `identity`, or a `Transfer-Encoding` that does not start with `chunked`;
  - the walk over the chunks fails (the last one is cut).
  - not followed: from 4.4 on the rest of a preface cut behind its first line shows `tcp.reassembled.length` 24, which is HTTP/2's doing, and bytes behind the preface
    in the body that are no whole HTTP/2 frame hide `tcp.reassembled.*` on the frame that ends the message.
- **TCP ports 500 and 199 take a segment by its payload** (issue #210; identical on 4.2.2, 4.4.19 and 4.6.10 in every probe; 4.6.4 could not be
  fetched, the PPA keeps only the newest build). These ports are not in the table of owned ports: a segment they do not take goes on to the
  other port and to the HTTP heuristic, as on a free port. Probes: one request per stream, client port 40001, `-T fields -e http.request.method`.
  - **Port 500** (ISAKMP) takes every payload of **28 bytes and more**, whatever it holds, whether it is the source or the destination port:
    `GET /a HTTP/1.1\r\nHost: \r\n\r\n` (27 bytes) is HTTP, `GET /a HTTP/1.1\r\nHost: a\r\n\r\n` (28) is not; `GET /` + `a` x n + ` HTTP/1.1\r\n\r\n`
    is HTTP for the lengths 18 to 27 and not from 28 on (n from 0 to 299 checked); a response of 38 bytes is not HTTP. The other port does not
    matter when it is higher (8080, 1900) and does when it is lower (80: HTTP first).
  - **Port 199** (SMUX) takes a payload whose first byte is 0x42, 0x43 or 0x44 (the tags of the SMUX register, register-response and commit
    PDUs; 0x41, the close PDU, is probably taken too but no HTTP method starts with `A`). Of the HTTP methods this takes `DELETE`, `CONNECT`,
    `CHECKIN`, `CHECKOUT`, `COPY`, `BCOPY`, `BDELETE`, `BMOVE`, `BPROPFIND`, `BPROPPATCH`, `BASELINE-CONTROL` (first letter `B`, `C` or `D`) and
    not `GET`, `POST`, `HEAD`, `PUT`, `OPTIONS`, `TRACE`, `PATCH`, `LOCK`, `MKCOL`, `MOVE`, `PROPFIND`, `SEARCH`, `UNLOCK`, `REPORT`, `NOTIFY`,
    `SUBSCRIBE`, `M-SEARCH`, `LABEL`, `MERGE`; the length of the payload does not matter (`DELETE` with a URI of 0 to 299 bytes is never HTTP) and
    a response (`HTTP/1.1 200 OK`) is HTTP.
  - **Binding**: the claim is made for each segment, by port, before HTTP's port is looked at. A conversation that went to HTTP **by a port**
    (8080, 1900 ...) is not bound to it: a later segment that 500 or 199 takes shows no `http.*` (stream: `SEARCH`, `NOTIFY`, then `DELETE` from
    port 199 to 8080: the third is not HTTP). One that went to HTTP **by the heuristic** (free other port) is bound, and its later segments are
    HTTP whatever 500 or 199 would take (client port 40002, port 199: `GET` then `DELETE` shows both methods, `DELETE` then `GET` shows only the second).
  Checked on `corpus/payload_ports` (`tools/corpus/gen_payload_ports.py`: eight seeds of 400 streams of one to three segments, methods of every first
  letter, lengths around 28, both roles, the other port free, HTTP's or owned; `make oracle`, 100% on 4.2.2 and 4.6.10 with and without
  reassembly, and on 4.4.19 except two `tcp.analysis` fields the 4.4 profile does not fill). `CONNECT` was added later (4.2.2 only, #304).
- **HART-IP on TCP port 5094 takes binary segments from HTTP** (found with the oracle, identical on 4.2.2, 4.4.19, 4.6.4 and 4.6.10; #98).
  Only the effect on HTTP is modelled, not the HART-IP fields. The port counts when no lower port of the segment is HTTP's, DNS's or another
  dissector's (80 with 5094: HTTP first; 8080 or a free port with 5094: HART-IP first, and what it does not take goes on to HTTP). A message has an
  8-byte header: version, message type, message id, status, sequence (2 bytes), and the length, a big-endian number at bytes 6 and 7 that
  counts the header. A segment (the start of a direction, or what follows the end of a message) starts a message when its second byte is 0 to 3
  or 15 and its third is 0 to 3 (the first and the rest do not matter), with reassembly on at 3 bytes, with it off only at 8. A segment that HART-IP
  takes has no `http.*` fields and does not bind the conversation. Then:
  - **The length**: the segments that follow take part until the message has its length in bytes, and HTTP sees nothing of them. A segment that
    ends the message and has bytes after it is taken as a whole; what is after the end must itself start a message (as above) or it is dropped; a
    message that follows one in the same segment is not looked at again. A length from 1 to 7 ends the message at once and drops the rest of the
    segment. A length of 0 takes every later segment of the direction with reassembly on, and nothing more with it off.
  - **A header cut short** (reassembly on): fewer than 8 bytes at the end of a segment wait for the next segment, which is joined to them; if the
    joined header does not start a message (second and third byte as above) the whole next segment is dropped. With reassembly off these bytes are
    dropped.
  - The case of #98: a request on port 8080, then three bytes `00 01 02`, then a segment of header lines only (`Host: a`): with reassembly on the
    headers are joined to the three bytes, the joined header gets a huge length, and HTTP never sees them; with reassembly off three bytes are not a
    message and the headers are HTTP.
  - **What follows the end of a message** (#209; identical on 4.2.2, 4.4.19 and 4.6.10, with reassembly on and off): when a segment ends a
    message that began in an earlier segment and the bytes after it start no message (the rule above), HTTP gets those bytes as a segment of their
    own, as if the HART-IP bytes before them were not there. Probe: a request on port 8080, a HART-IP header of length 20 with 14 bytes, then
    6 zero bytes and `cde`, then `Host: a`: with reassembly on `cde` has no line end, so HTTP holds it and the next segment joins it (frame 4
    shows `tcp.segment` 3,4 and `tcp.reassembled.length` 14, no `http.host`); a rest of `Host: a` + CRLF CRLF shows `http.host` on the frame
    that ends the message; a rest that is a whole request shows its `http.request.method`; a rest that begins with a byte below 0x20, or 8
    bytes or more that HTTP does not hold, is not held (the next segment shows its own fields). With reassembly off the rest is read as a
    segment of its own too. Whether HTTP takes the rest is decided for the rest, as for any segment (a port of HTTP's, the heuristic, or a
    conversation it already took). Not so for a message that ends inside the segment it started in, or inside a header joined with the next
    segment: what follows there is read as the start of the next message, or kept as the start of a header.
  - **Reassembly fields** (reassembly on): the segment that ends a message that took several segments shows `tcp.reassembled.length`,
    `tcp.segment.count`, `tcp.segment` (the frames that carried the message, the first one where it began, a header cut short included) and
    `tcp.segments` 1. The length is the length of the message, except for a header that was cut short and joined with the next segment (3 to 7
    bytes): then it is all the bytes of the joined segments, also when the joined bytes are no header (`tcp.segment` then lists the frames
    of the header and of the segment that joined it, the joined bytes are not read as a message) or announce a length below 8. A message
    that fits one segment, one of length 1 to 7 and one of length 0 show none. While HTTP waits for the rest of a message (a held first line
    without a line end), the segments that follow it join that message whole and HART-IP does not see them.
  Checked on `corpus/hart` (`tools/corpus/gen_hart.py`: eight seeds of 400 streams each, 100% of the cells on 4.2.2 and 4.6.10, and on 4.4.19
  except two `tcp.analysis` fields that the 4.4 profile does not fill; flows and reasm modes). Left out of the corpus because they are
  not modelled: port 443 (TLS, #90), port 3689 (another dissector takes it), lengths 1 to 7 followed by more segments, and text that follows a
  header joined with the next segment (the text becomes a header of its own, whose rules are not worked out). Not modelled: the HART-IP fields
  themselves.
- **Port 9955 (AllJoyn) takes some requests** (found with the oracle, identical on 4.2.2, 4.4.19, 4.6.4 and 4.6.10; #97). On a segment
  with 9955 as either port, and no lower port that is HTTP's, a payload goes to AllJoyn when its first byte is even and not zero and its
  second byte without the top bit is at least 17; nothing else counts, not the length (two bytes are enough). So `POST`, `HEAD`, `PUT`,
  `DELETE`, `TRACE`, `PATCH`, `NOTIFY`, `LOCK` and status lines (`HTTP/...`) are taken, and `GET`, `OPTIONS`, `CONNECT`, `M-SEARCH` and
  `SUBSCRIBE` (odd first byte) stay HTTP. A taken segment has no `http.*` fields. With reassembly off that is all: each segment is judged
  alone and the conversation is not bound. With reassembly on, AllJoyn then holds the direction for as many bytes as its own message
  header says (the length at bytes 4 to 7, big-endian, plus a fixed part that grows with the second byte; 156 plus the length for a second byte of
  `O`), so every later segment of that direction, HTTP-shaped or not, shows nothing; the other direction is not affected. A conversation
  that HTTP bound before the first taken segment is not affected. Only the case where the length field is huge (any text, so every
  HTTP request and status line) is modelled: the direction is held for good. A short binary message, after which HTTP shows again, is not.
- **Differences, each with an issue**: port 443 (TLS) is not owned in our table: DNS on 53/5353 against 443 is
  read as DNS where tshark gives it to TLS (#90).

## IPv4 defragmentation (`ip.defragment`, #624)

Observed with tshark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 on `tools/oracle/ip_defrag.py` (seeded random
fragmentation compared field by field through `-T fields`). With the default preference:

- A fragment is plain data (`frame.protocols` ends in `ip:data`) with no upper-layer fields, the first
  one included. The frame that completes the datagram carries `ip.fragments`, one `ip.fragment` per fragment
  (frame numbers, ordered by fragment offset, equal offsets in arrival order), `ip.fragment.count`,
  `ip.reassembled.length`, `ip.reassembled.data` and the fields of the protocols above IP, dissected from the
  reassembled bytes. Earlier frames show `ip.reassembled_in` (`ipv6.reassembled.in`: the frame that completes the datagram) only with `-2`, from the first pass (#690); oxishark does this without `-R` (with a read filter the numbers differ and it shows nothing), and only when `-e` or `-Y` names the field: `-T json` or `-T ek` without `-e` would list it in tshark and does not here. The first pass remembers at most 4,000,000 fragments (beyond that the run stops with the "exceeds memory budget" error); stopping early with `-c` or `-a filesize` is untested. A duplicate, overlapping or out-of-order fragment gets the field like any other (checked on 4.2.2 with the random captures of `ip_defrag.py`).
- Datagrams are told apart by source, destination and `ip.id` XOR `ip.proto` XOR the number of the outermost 802.1Q tag (0 without one, #887; observed on 4.2.2, 4.4.7 and 4.6.4): two datagrams whose three values mix to one number share fragments (the pieces that disagree show up as `ip.fragment.error`), and the same `ip.id` in two VLANs are two datagrams. IPv6 fragments are joined across VLANs and use the identification alone. After a datagram completes, the
  next fragment with the same four values starts a new one (a duplicate of a completed fragment never completes).
- The first fragment seen with `MF` clear (the tail) fixes the length. A later tail that ends elsewhere is flagged
  `ip.fragment.multipletails`; a fragment that extends past the end is flagged `ip.fragment.toolongfragment`.
  Flagged ones are listed under `ip.fragment.error` instead of `ip.fragment`, and still count in
  `ip.fragment.count`. The reassembled length is the one of the first tail.
- Overlap: walking the fragments by offset, a fragment that starts before the furthest end seen so far gets
  `ip.fragment.overlap`; fragments that start at or past the datagram end are not checked. Where the bytes of an
  overlapping part differ from the ones that came first in that order, `ip.fragment.overlap.conflict` is set (and
  the fragment goes under `ip.fragment.error`). In the reassembled data the earlier bytes win.
- A fragment whose capture is cut short, or whose `ip.len` exceeds the frame, takes no part: the frame is
  dissected as it stands (a cut first fragment still shows its UDP fields). `ip.len` 0 reads as the frame length.
- A datagram whose upper layer disagrees with its length (`udp.length` beyond the reassembled data) is shown
  with the fields that could be read and a malformed note, as for an unfragmented datagram.
- Booleans print `True` and `False` (`1` and `0` in 4.0).

`-o ip.defragment:FALSE` keeps the stage 0 dissection (fragments one by one, UDP in the first one). Not done yet:
`ip.reassembled_in` on the earlier fragments (`-2`), TCP over fragmented datagrams (no conversation analysis for
them), and the statistics tables still use their own UDP fragment tracking. IPv6 is the next section.

**Protocol hierarchy (`-z io,phs`, #659, #800).** With the default preference tshark shows every fragment as
`eth:ip:data` (a first fragment too, also when it holds a whole UDP, TCP or ICMP header, and an ICMP error without a
quoted packet that the hierarchy would skip), and the datagram under the frame that completes it, with the length of that
frame only (`udp frames:1 bytes:42`, `data frames:3 bytes:3102` for the four fragments of `ipv4_fragments.pcap`;
observed on 4.2.2, and on the 99 cases of `tools/oracle/udp_fragments.py` for IPv4 with the default, `TRUE` and `FALSE`).
oxishark does this when every statistic of the run is `io,phs`, by the same defragmentation as the fields; with other
tables in the run the hierarchy still shows the first fragments by their own protocol (#100).

## IPv6 defragmentation (`ipv6.defragment`, #689)

Same method and versions as above (`tools/oracle/ip_defrag.py` with an IPv6 mode: UDP, ICMPv6 echo, TCP-like and
opaque payloads, one fragment header right after the base header). The completing frame shows the same things as
for IPv4 under the `ipv6.` names, and the preference is `ipv6.defragment` (default on):

- A fragment (the first one too) is `eth:ethertype:ipv6:ipv6.fraghdr:data` with no upper-layer fields. The frame
  that completes the datagram carries `ipv6.fragments`, one `ipv6.fragment` (or `ipv6.fragment.error`) per fragment,
  `ipv6.fragment.count`, `ipv6.reassembled.length`, `ipv6.reassembled.data` and the upper layers dissected from the
  reassembled bytes. `-T fields` prints `ipv6.fragments` (a field without a value) as `1`, where `ip.fragments`
  prints the bytes.
- **Statistics (#100, #800).** The IPv6 taps see a datagram only once it is whole (observed on 4.0.17, 4.2.2, 4.2.6,
  4.4.19, 4.6.4 and 4.6.10, `tools/oracle/udp_fragments.py`: four fragments in ten orders, repeated, cut and mixed with
  another identification, `-q -z conv,udp -z endpoints,udp -z conv,ipv6 -z endpoints,ipv6`). A fragment that does not
  complete one is in none of these tables (IPv4 counts every fragment in the IP tables and only the datagram in the UDP
  ones); the completing frame is counted once, with its own length and time, and its UDP table row uses the ports of the
  reassembled datagram. oxishark does this for tables without filters when no other kind of table, display filter or
  output format is asked for (`StatsFragments`, the same defragmentation table as the fields); `io,phs` and filtered
  tables of IPv6 fragments still differ (#800).
  Known gaps (#100): a fragment with an empty payload (on its own or as the completing frame) is counted by tshark and
  treated as plain data by oxishark; an IPv6-in-IPv6 tunnel counts the completing frame twice in tshark's IPv6 tables;
  a fragment header inside a fragmented datagram gives no UDP row. With IPv4 and IPv6 fragments mixed in `conv,udp` and
  `conv,ipv6` the IPv4 UDP fragments are still counted one by one, and with another kind of table (`-z conv,tcp`) or
  a display filter (`-Y`) so are the IPv6 ones. Unfinished datagrams dropped to stay within the limits are reported
  like the other lost state (stderr line, `--ox-strict` exits 20).
- Datagrams are told apart by source, destination and the identification of the fragment header only, not by the
  next header. The protocol of the reassembled data is the next header of the fragment that completes the datagram
  (not the first fragment's). Overlap, conflict, multiple tails and too-long fragments are flagged like IPv4's.
- A fragment cut by the capture, or whose `ipv6.plen` exceeds the frame, is not reassembled and shows as `data`
  (unlike IPv4, where such a first fragment keeps its UDP fields).
- With `-o ipv6.defragment:FALSE` the first fragment (offset 0) is dissected as a whole datagram: its UDP or
  ICMPv6 fields show, the others are `data`.
- Not done: extension headers inside the fragmented part (a reassembled datagram whose next header is hop-by-hop,
  routing, destination options or another fragment header is shown as the data it is without them), and the
  statistics tables still use their own UDP fragment tracking.
- Fragments inside fragments (a tunnel): the outer datagram is reassembled first and a fragment found inside it is
  data. A fragment inside one that is not reassembled (cut IPv4, or its preference is off) is handled as if it were
  the outer one. tshark also reassembles the inner datagram once all of its fragments came; not done here.
- `-2 -R` sees reassembled datagrams, also when it rejects their earlier fragments. A rejected fragment is listed in
  `ip.fragment` and `ipv6.fragment` under the number that the next accepted frame gets.

### Datagrams that a rejected frame completes, with `-2 -R` (#774)

Observed on 4.2.2, 4.4.7 and 4.6.4. Three UDP fragments of one datagram, the last
one with another time to live, then its first fragment twice again; `-2 -R 'ip.ttl == 64' -T fields -e frame.number
-e ip.fragment -e udp.srcport`:

- The third accepted frame (the fourth packet) prints `3`, `1,2,3` and `5000`: the rejected frame that completed
  the datagram had the number 3 too, and the frame that gets that number shows the datagram. The read filter itself
  does not see this: `-R 'ip.fragment.count == 3 && ip.ttl == 64'` keeps nothing.
- It shows only on an uncut, nonempty fragment with the same addresses, identification and (IPv4) protocol, whatever its offset.
  An unfragmented packet with the same identification, or a fragment of another datagram, shows itself as usual.
- Both frames must have the same number of protocol layers in front of the fragment, as `frame.protocols` counts them;
  which ones they are does not matter. An IPv6 extension header counts 1, IP in IP 1, a VLAN tag 2 (`vlan` and
  `ethertype`), GRE 2 (`gre` and the inner `ip`). Examples with a rejected frame that completes the datagram and an
  accepted one that gets its number, the datagram is

  | rejected | accepted | shown |
  | --- | --- | --- |
  | IPv6 | the same behind destination options | no |
  | IPv6 with destination options | with hop-by-hop options instead, or IPv6 in IPv4 | yes |
  | IPv6 with destination options | behind one VLAN tag | no |
  | IPv6 with two extension headers | behind one VLAN tag, or in GRE | yes |
  | IPv4 | IPv4 in GRE | no |
  | IPv4 in GRE | IPv4 behind two more IPv4 headers | yes |
  | IPv4 behind one VLAN tag | behind two tags with the same number | no |

  The size of an extension header and IPv4 options change nothing. In a pcapng file with several link types,
  `eth`, `sll` and SNAP count one more than `raw`, `ppp` and `null` (which have no `ethertype` or `llc`),
  and radiotap counts four layers in front of IP (`radiotap:wlan_radio:wlan:llc`). Link type 228 (raw IPv4) with a
  version 6 packet has `ip` in front of `ipv6` before 4.6, so it counts one more than `raw`.
  This is about the frame that shows the datagram only: the fragments themselves may be behind different layers.
- With several rejected completions before one accepted frame, only the last one with the same key counts, also when
  just an earlier one has the right number of layers.
- The accepted fragment also starts a new datagram. If that one completes later among the packets read, the frame
  shows no datagram (its number then belongs to the later one).
- For IPv6 the next header of the frame that shows the datagram names the protocol, not that of the frame that completed it.

`crates/oxishark-cli/tests/two_pass.rs` has these cases and `tools/oracle/ip_defrag.py` a random comparison.

## IPv6 extension protocols directly inside IPv4 (#270)

`tools/oracle/ipv4_extensions.py` checks each capture and wire length
through an eight-byte header and a UDP or opaque payload. On 4.0.17,
4.2.2, 4.2.6, 4.4.19 and 4.6.10, IPv4 protocol numbers 0, 43, 44 and
60 add `ipv6.hopopts`, `ipv6.routing`, `ipv6.fraghdr` and `ipv6.dstopts`
after 2, 0, 8 and 2 captured bytes respectively, for nonempty reported
payloads. A missing byte can give `_ws.short` before entering the node.

Compare `-nr corpus/generated/rawip_101_seed1.pcap -q -z io,phs,frame.number==297`
with and without `-o ip.defragment:FALSE`. With the preference off the
first fragment ends in `ipv6.hopopts:_ws.unreassembled`. By default
its payload appears as `data`. Frame 399 is unfragmented and gives
`ipv6.hopopts:_ws.malformed` both ways. These observations cover a
single extension and do not imply IPv4 fragment reassembly.

## IP packets that end in or before the next header (#1467)

Observed on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 for all protocol numbers, IPv4 and IPv6, with the packet or the
capture ending after each byte (`tools/oracle/ip_payloads.py`):

- **IPv4 without data** goes to no dissector: no protocol above `ip` and no mark, whatever the number is. This holds for the
  packet, not for what an authentication header leaves. **IPv6 without data** does go to the dissector: `_ws.malformed`
  for a number that has one, nothing for the others (59, 253 and so on).
- **Numbers without a dissector** never get a mark. Their payload is `data` if the capture has a byte of it, and nothing if not.
- **The others read in steps**, and the first step that does not fit decides: `_ws.malformed` when the packet ends in it,
  `_ws.short` when the capture does. So a GRE header (steps of 2 bytes) with 1 byte captured of 3 is short, and with 2 of 3
  malformed. The steps are in `IP_PROTOS`, `plain_header` and the functions of the protocols in `dissect.rs`.
- **The protocol is there from some byte on**: at once for `esp`, `dsr`, `vines_frp`, `ax25`, `lwl4`, `ax4000` and `ncs`, after the whole
  header for `nhrp` (18), `eth` (14) and `sctp` (12), after 4 bytes for `gre`, `dccp`, `ospf`, `l2tp`, `udplite` and `mpls`. `pim` is there
  after one byte up to 4.2 and after two from 4.4 on; `pgm` after 20 on 4.0 and at once later.
- **Too short for the protocol, so `data`**: fewer than 32 bytes for `xtp`, 4 for `dsr`, 38 for `lwl4` and 18 for `pgm`.
- **NSH (145) and PLE (147)** have a dissector from 4.6 on.
- **The mobility header (135) and Shim6 (140)** are extension headers to IPv6: they can be malformed or short, but `io,phs` has no
  `mipv6` or `shim6` below `ipv6`. Below `ip` it has.
- **An IPv6 fragment without data** goes to the protocol that it names, whatever its offset is.

Not done: what the headers announce (options, lengths, the packet inside) is not read for most of these protocols, so a packet
that ends there has no mark, and COTP (29), which tshark recognizes by its content, is `data`.

## Host lists (`-z hosts`, #57)

On the A and AAAA responses in `tools/oracle/captured_dns.py` with
`-nr- -N nd -q -z hosts`, 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10
print `192.0.2.1` and `2001:db8::1` with the final name `zzz.test`.
`-Y "frame.number == 1"` keeps both mappings. With `-c 2`, only the
IPv4 row with `ask.test` remains. `-N d` also collects the names.
`-z hosts,ip` selects IPv4, and `-z hosts,ipv4 -z hosts,ipv6`
prints two IPv6 reports. Invalid families return 1.
With `-n -H hosts.txt`, a supplied but unseen address also appears
except on 4.2. The order within a family varies. Compare the header
and the sorted rows for this case.

### Which records give a name (#1486)

Measured with one message per rule (`messages` in `tools/oracle/captured_dns.py`) on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10:

- Without `-N` and `-n` the list has the names of the capture, as with `-N d`. With `-n`, `-N n`, `-N m` or `-N t` it has none, and `-n` after `-N d` empties it too.
- A and AAAA records of class IN count in every DNS message: in a query, in an update, over TCP, over mDNS and LLMNR, on any port that DNS is dissected on, and in the message that an ICMP error quotes. The cache-flush bit of the class does not matter, except that an A record with it outside mDNS gives no name from 4.2 on (its address is not decoded there).
- PTR records count from 4.2 on, if the owner is a whole address: four decimal numbers without leading zeros below `in-addr.arpa`, or 32 digits below `ip6.arpa`, in any case.
- The last record that names an address wins, whichever type it has. The same name in other letter case is no new name: the first spelling stays.
- The records of a message in several IPv4 fragments or TCP segments count once it is complete.
- 4.0.17, 4.2.2 and 4.4.19 keep 63 bytes of a name, 4.6.4 and 4.6.10 all of it.
- With `-H` and a name for the same address in the capture, 4.0.17 shows the name of the capture, and 4.4.19, 4.6.4 and 4.6.10 the one of the file.

## All IPv4 addresses (`-z ip_hosts,tree`, #57)

On 4.2.2, 4.2.6, 4.4.19 and 4.6.10,
`-n -q -o ip.defragment:FALSE -z ip_hosts,tree -r web/examples/varied.pcap`
shows 531 events and 1062 occurrences of 127.0.0.1. On generated/random_seed1.pcap
the equal counts start with 99.99.108.213 followed by 99.34.31.130. Ties use
descending address text, not numeric order. In the 4.2 table the longest
indented address can widen the first column beyond the All Addresses label.
The 4.0.17 package lacks this tree.

**In a tunnel** every IP header of the family counts, but with the addresses of the innermost header, of whatever family (#1541).
So 10.0.0.1 > 10.0.0.2 with 192.168.0.1 > 192.168.0.2 inside gives `192.168.0.1` and `192.168.0.2` twice each and no row for the outer
addresses, and IPv6 inside IPv4 puts IPv6 addresses into the IPv4 tree. This holds on 4.2.2 and 4.6.10 for `ip_hosts`, `ip_srcdst`, `dests`,
`ip_ttl` (with the TTL of each header) and their IPv6 forms. A packet quoted by an ICMP error changes nothing. If the capture ends
inside the inner header, its source counts when it is there, with the destination of the header around it. Not the same: on 4.2.2, when the
capture ends one byte before the end of an inner source route, tshark has the last address of the route and `oxishark` the outer destination.

## All IPv6 addresses (`-z ipv6_hosts,tree`, #57)

With `-n -q -r docs/samples/dns_basic.pcap -z ipv6_hosts,tree`, the
single IPv6 event contributes one occurrence of 2001:db8::2 and one
of 2001:db8::1, in that order. Both rows show 100.00% and a burst
start of 2.000. As with IPv4, 4.2 uses the shorter heading and the
4.0.17 package lacks this tree. The stats checks compare both an
unfiltered tree and a separate filter in a multi-table command.

## DNS query statistics (#57)

With `-nr docs/samples/dns_basic.pcap -q -z dns,tree`, releases 4.0.17
through 4.6.10 show two queries with a mean payload of 30.50 and a
mean name length of 12.50. The IPv6 query bursts at 2.000 seconds.
4.0 and 4.2 nest the type and class under Total Packets. 4.0 spells
out AAAA (IPv6 Address) and A (Host Address). 4.4 and 4.6 put those
groups at the top level and add Answer Type and Query Name.
In the generated queries in `tools/oracle/stats.py`, the name `x`
contributes to 4th Level or more on all five versions. The two and
three label names have their own buckets. Repeating the same UDP
query with transaction ID 7 two seconds later leaves the retransmission
counter at zero. Changing the destination port to 5353 or 5355 leaves
the tree empty.

## Destinations and ports (#57)

With `-nr docs/samples/dns_basic.pcap -q -z dests,tree -z ipv6_dests,tree`,
the IPv4 tree groups two packets under 192.0.2.2 and UDP, with 60001
before 53, each at 50%. The IPv6 tree shows 2001:db8::2, UDP and 53.
On `corpus/synthetic/arp_icmp.pcap` the transport is NONE and the
port is 0 in each tree. The SCTP cuts in `tools/oracle/stats.py`
show port 6000 from four captured transport bytes. The installed
4.0.17 package lacks these trees.

## Source TTLs and hop limits (#57)

With `-nr docs/samples/dns_basic.pcap -q -z ip_ttl,tree -z ipv6_hop,tree`,
the two IPv4 packets share TTL 64. The single IPv6 packet has hop
limit 64 and burst start 2.000. Each destination percentage uses its
parent TTL count. In the `hop_limits` fixture in `tools/oracle/stats.py`,
two of the four packets at TTL 10 share a destination, giving 50%.
Ties sort by descending label text, with 64 before 2 before 111.
The installed 4.0.17 lacks both reports.

## Separate source and destination addresses (#57)

With `-nr docs/samples/dns_basic.pcap -q -z ip_srcdst,tree`, 192.0.2.1
accounts for both source events and 192.0.2.2 for both destinations.
The IPv6 equivalent is `-z ipv6_srcdst,tree`. A filter excluding every
packet leaves both headings with zero counts. The first column is at
least 33 characters on 4.2 and 49 on 4.4 and 4.6. A 39-character IPv6
address widens the 4.2 column to 42. See `tools/oracle/stats.py` for
the paired tables with and without a frame number filter.

## IPv4 transport types (`-z ptype,tree`, #57)

With `-n -q -o ip.defragment:FALSE -z ptype,tree -r web/examples/varied.pcap`,
4.2.2 and 4.2.6 show 387 TCP, 104 UDP and 40 NONE. On 4.4.19 and
4.6.10 the four quoted UDP packets count towards NONE (100 UDP and 44
NONE). The 4.2 heading is shorter. The 4.0.17 package lacks this tree.
On synthetic/rawip_101.pcap a tie puts UDP before TCP. The rate uses the
span of IPv4 tap events (blank for the single one in arp_icmp.pcap),
while the burst times use the capture origin, like packet lengths.

## IPv6 transport types (`-z ipv6_ptype,tree`, #57)

On 4.6.10, `-nr corpus/synthetic/rawip_229.pcap -q -z ipv6_ptype,tree`
shows one UDP, one TCP and one NONE in that order. With a 16-byte SCTP
or DCCP packet truncated at every boundary from 0 through 16 bytes,
the first four prefixes count towards NONE. The other 13 count towards
the transport. This holds for both address families. The SCTP port
fields themselves require 12 bytes. See `transport_types` in
`tools/oracle/stats.py`.

## Packet lengths (`-z plen,tree`, #57)

With `-n -q -o ip.defragment:FALSE` on TShark 4.6.10, the packet length
table uses the reported length even if just 10 bytes were captured. A
record of length 60 goes in 40-79. The ten ranges start at 0, 20, 40, 80,
160, 320, 640, 1280, 2560 and 5120. Rates divide by the time between
the first and last matching taps, in milliseconds. With
`-r web/examples/varied.pcap -z 'plen,tree,frame.number >= 530'`, frames
530 and 531 are 22 microseconds apart. The rate is 90.9091 while the burst
starts at 21.930 seconds relative to the first input frame. The same
filter and time origins work for `ip_hosts,tree`. Filtered `ptype,tree`
is outside this subset (#251). A duration
of zero leaves that column blank. Single precision reproduces the
average rounding on `rawip_229_seed1.pcap` and `rawip_dlt12_seed2.pcap`
(51.10 and 59.97).

For four 60-byte records at 0, 104, 200 and 201 ms, the peak is 0.0200
at 0.200 seconds. Change 104 to 105 and it becomes 0.0300 at 0.105.
This matches twenty 5 ms slots, including the current one, with the
earliest packet time in the oldest occupied slot as the start. A slot
at time zero initially participates even for an empty size class (see
`dns_basic.pcap`). An equal peak leaves the earlier result in place.
A late packet can contribute within the current window. Times 0, 112,
113 and 22 ms give 0.0300 at 0.022. The installed 4.0.17 binary does
not list this table in `-z help`.

## Statistics: `-z conv,*` and `-z endpoints,*` (issue #27)

Implemented in `crates/oxishark-core/src/stats.rs` (`conv,eth`, `conv,ip`, `conv,ipv6`, `conv,tcp`, `conv,udp` and the same five
`endpoints,*`, each with an optional display filter after the protocol: `-z conv,tcp,tcp.port==80`). The tables are
tshark's text byte for byte; `python3 tools/oracle/run_all.py stats <corpus>` runs every table on every file of a corpus
with tshark's default preferences (IP defragmentation off on both sides, see below) and counts the tables that are
identical. `make oracle` gates `synthetic`, `loopback`, `reasm` and `reasm_edge` at 100%.

**Ethernet.** `conv,eth` / `endpoints,eth` see every frame whose 14 header bytes were captured (a 13-byte frame gives no
row); 802.3 length frames, VLAN-tagged frames and unknown EtherTypes count like any other, with `frame.len` as the byte
count. Observed with tshark 4.2.2 and 4.6.10 on hand-made single-frame captures. A second Ethernet header inside a
tunnel (GRE with protocol 0x6558) is a second hit; we do not dissect tunnels yet.

**Output.**
- Rows are sorted by falling packet count (both directions); equal counts stay in order of first sight. A conversation
  is `src <-> dst` of its first packet, `<-` counts the other direction. `frame.len` is the byte count, not the captured
  length. Times are relative to the first frame of the capture, `start` has nine decimals and the duration four, both
  computed with the same `double` arithmetic as tshark.
- **`-t`** (#1507; `tools/oracle/table_times.py`, the same on 4.0.17 to 4.6.10) changes the start of a conversation: a time of day under `Absolute Time`,
  a date and time under `Absolute Date`, both in whole seconds and without a zone letter, and the heading of the byte counts is then `Size`; with `-t e` the seconds since 1970
  as a `double` with nine decimals (`1700000000.900000095`). `-t d` and `-t dd` are the same as `-t r`. Digits (`-t ad.3`) change nothing.
- Byte counts print as `format_size`: `7556 bytes`, `11 kB`, `3 MB` (a unit from 10 000 on, powers of 1000).
- Several `-z` options print their tables in the **reverse** order of the command line, after the packet output.
- **[4.6]** the endpoint tables use another layout (byte counts with units, other column widths); the conversation
  tables are the same in every release.

**What a tap receives** (found by comparing against tshark; the rules live in the dissector, `Taps` in `dissect.rs`):
- IPv4 and IPv6: once per IP header, after the header and its options (IPv6: its extension headers) were read without
  an exception. For an IPv4 header cut short inside its options see "Cut-short IPv4 headers with options" below.
  An IPv6 extension header cut short throws on every release. With a loose or strict source route the
  destination is the last address of the route, which is also the destination TCP and UDP see.
- An IPv6 routing header with segments left changes the destination TCP, UDP and ICMPv6 see, not the one of the IP tables
  (#671; 4.2.2, 4.4.7 and 4.6.4, `-z conv,udp`, `conv,tcp`, `endpoints,udp`, `udp.stream`; segments left 1, 2, 3 and 9): types 0 and 3 give the last address of the
  header (type 3 with the prefix its shortened address leaves out taken from the destination before the header: `ipv6.dst`, or
  what a routing header in front of it gave; what is too little for one more address
  at its end is ignored, and with more padding and last address than data, `CmprI` 15 and a padding of 7 on 16 bytes, there is
  no address), types 2 and 4 the first. Types 1,
  5, 6, 43 and 253, no segments left and a header in an ICMPv6 quote keep `ipv6.dst`. `conv,ipv6`, `ipv6_dests,tree` and the
  fields always show `ipv6.dst`.
- A routing header that is too short for what it announces ends the packet: `eth:ipv6:_ws.malformed` in `io,phs`, no UDP
  conversation (4.2.2, 4.4.7 and 4.6.4; `routing` in `tools/oracle/ipv6_extensions.py`, some 700 headers). With segments left or not: type 2 below 24 bytes; type 4 when
  the segments up to its Last Entry do not fit (`Hdr Ext Len` 2 and Last Entry 1); type 3 of 16 bytes that leaves nothing out of its address.
  Types 5 and 6 (RFC 9631, identifiers of 2 and 4 bytes from the fifth byte on) are read up to the one that Segments Left
  counts to and up to one that is zero, whichever comes later: 8 bytes of type 5 fit segments left 1 and not 2, 40 bytes of type 6 not 9.
  4.6.10 does not look for a zero one, only for the one Segments Left counts to (#1049; 1,021 headers on 4.2.2, 4.4.19, 4.6.4 and 4.6.10).
  The contents are read in order and end the packet at the first address that does not fit, so a capture that ends in the header is
  `_ws.short` before that place and `_ws.malformed` from it on: with type 2 of 16 bytes from the eighth byte on.
- A routing header of type 0 with an odd `Hdr Ext Len`, or of type 2 with one that is not 2, matches `-Y _ws.malformed` as soon as its
  first eight bytes are captured, also in the quote of an ICMPv6 error and in a reassembled datagram (#892; 4.2.2, 4.4.19, 4.6.4 and
  4.6.10, `marks` in the same script). This is no exception: what follows is dissected, and `io,phs` does not show it.
- TCP: a conversation is a `tcp.stream`, so a reused port pair is two rows. **[4.2]** a segment reaches the tap only if
  its options were read without an exception, **[4.4, 4.6]** as soon as the header length is at least 20. A bogus
  header length never does.
- UDP: once the checksum field was read and `udp.length` is at least 8 (or the packet is an IPv6 jumbogram).
- A packet quoted inside an ICMP or ICMPv6 error is not a packet of its conversation (#649, #731). Observed on 4.2.2 with
  `-q -z conv,udp`, `conv,ip`, `conv,ipv6` and the same `endpoints,*`, with and without a table filter and `-Y`: a probe at
  second 5, the error that quotes it at second 9 and another probe at second 6 give start 5 and duration 1.0000. An error at
  second 1 whose probe follows at second 5 leaves start 5, and if a datagram of other hosts at second 2 comes between them,
  that one is listed first. If the error quotes the probe but the reply is the first packet of the conversation in the file,
  the row runs from the replying host. A conversation or host that is only quoted has no row; an error quoted in an error
  adds nothing either, and neither does a quote cut to 8 bytes of UDP or by the snapshot length. `tools/oracle/quoted.py` compares
  these cases and seeded random captures of nested and cut quotes; 4.4.7 and 4.6.4 print the same rows.

**IPv4 hierarchy entry (#265).** On TShark 4.0.17, 4.2.2, 4.2.6,
4.4.19 and 4.6.10, `-q -z io,phs,frame.number==223` on
`rawip_228_seed1.pcap` stops at IP. One byte suffices to reject a
bogus version or IHL below five. A valid version and IHL instead need
the remaining header. A timestamp option of length two throws even
when the entire header was captured (edge_seed1 frame 878). See the
Ethernet and raw IPv4 cases in `tools/oracle/stats.py`.

When the capture ends inside the option area, 4.0 and 4.2 report a
short snapshot. In 4.4 and 4.6 an undersized option already reached by
the second option walk can instead give a malformed packet. For example
edge_seed1 frame 23 starts with a two-byte loose source route followed
by a captured pointer. In contrast, a snapshot ending immediately after
its length still gives `_ws.short` on every tested release.

**Cut-short IPv4 headers with options** (clean-room observations from black-box experiments; they replace an earlier paragraph and
function derived from reading Wireshark source, which broke the clean-room rule, see issue #27 and the PR that replaced them).

Method: `tools/oracle/ipopt_tap_matrix.py gen` writes a LINKTYPE_RAW capture of 146432 IPv4/UDP frames (bytes built with `struct`);
every frame carries its own number in the source address `10.a.b.c`. `run` feeds the capture to each tshark on stdin and reads which
source addresses appear in the table of

    tshark -r - -q -z conv,ip

A frame whose address is missing was not given to the IP tap ("skipped"). The matrix: option kind (0, 1, 7, 11, 12, 25, 68, 82, 130,
131, 133, 134, 136, 137, 148, 99) x claimed option length (none, 0, 1, 2, 3, 4, 7, 8, 11, 12, 40) x IHL (6, 7, 8, 10, 15) x padding after
the option (EOL or NOP) x bytes in front of it (nothing, one NOP, three NOPs, a 3-byte unknown option) x capture length (the whole frame,
and every cut from 20 bytes up to the header length). A second run used a random generator (random option areas, kinds 0-255, random
capture lengths; about 800000 frames in the final run, frames holding a complete CIPSO option left out, see the open point below).
Releases: 4.2.2, 4.4.19, 4.6.4, 4.6.10. Tapped frames of the matrix: 24320 (4.2.2), 69590 (4.4.19), 69408 (4.6.4), 76240 (4.6.10) of
146432; of the 118272 cut frames (`cap` < `hl`) 4.2.2 taps none.

Notation: `hl` is the header length (IHL x 4), `cap` the number of captured bytes, `pos` the offset of an option (options start at 20).
Examples (option bytes, then `tapped` or `-` for 4.2.2, 4.4.19, 4.6.4, 4.6.10):

| Frame (option area, `cap` of `hl`) | 4.2.2 | 4.4.19 | 4.6.4 | 4.6.10 |
|---|---|---|---|---|
| `00` (EOL), 21 of 24 | - | tapped | tapped | tapped |
| `01` x 11 (NOPs), 31 of 32 | - | - | - | - |
| `63 03` (unknown kind, length 3), 22 of 24 | - | - | - | - |
| `63 04 04` (unknown kind ending exactly at `hl`), 23 of 24 | - | tapped | - | - |
| `07 07 04 00 00 00` (record route, ends at 27), 26 of 32 | - | - | - | - |
| `07 28` (record route claiming 40 bytes), 22 of 32 | - | - | - | tapped |
| `07 28 04 00 00 00 00 00 00 00` (the same), 30 of 32 | - | tapped | tapped | tapped |

Rules for `cap` < `hl` that reproduce every frame of the matrix on the four releases. 4.2.2: never tapped. Otherwise, walk the options
from `pos` = 20 over the captured bytes; the first condition that applies decides:
1. `pos` >= `cap` (the walk ran off the captured bytes): skipped. This includes `cap` = 20 and a chain of NOPs.
2. Kind 0 (EOL): tapped. Kind 1 (NOP): `pos` + 1, go on.
3. The length byte is not captured: skipped. Length below 2: tapped (a bad length ends the walk).
4. `pos` + length > `hl` (the option claims to leave the header): **[4.6.10]** tapped; **[4.4, 4.6.0-4.6.9]** tapped only if `cap` >= `hl` - 2,
   else skipped.
5. A known kind whose length is below its minimum (it is judged once the byte after the length is captured): skipped. Minimums: 3 for
   kinds 7, 130, 131, 133, 137; 4 for 11, 12, 68, 136, 148; 6 for 134; 12 for 82; kind 25: 8 when the high nibble of the byte after the
   length is 0 or 8, else 3; kind 154: 8 on 4.6.4 and 4.6.10 only (on 4.4.19 and 4.2.2 it has no minimum). The same minimums make a
   fully captured header give no tap on every release.
6. `pos` + length > `cap`: skipped, except **[4.4.19]** an option of a kind that is not in {7, 11, 12, 25, 68, 82, 130, 131, 133, 134, 136,
   137, 148, 149} and ends exactly at `hl`, which is tapped. (4.6.4 and 4.6.10 skip it.)
7. Otherwise `pos` += length and go on.

Open: a complete CIPSO option (kind 134) with malformed content gives no tap on every release in the random frames; we tap it.

**Not done / known differences:**
- For `corpus/synthetic/ipv4_fragments.pcap`, TShark's default and
  `-o ip.defragment:TRUE` count one UDP hit on the completing frame
  (42 bytes at 0.030000000). FALSE counts 1034 bytes at zero.
  The four IPv4 hits stay on their own frames. Reordering fragments
  3, 1, 2, 0 still gives one UDP hit on the fourth frame, now 1034 bytes.
  A missing middle fragment gives none. Duplicate ranges do not fill
  holes. Truncating the first fragment by one byte leaves the UDP hit
  on that first frame. See `tools/oracle/udp_fragments.py`. The general
  statistics suite continues to check FALSE because the coverage tracker
  supplies UDP headers without reconstructing application data.
  With the original file, `-z 'endpoints,udp,udp.port == 6000 && frame.number == 4'`
  counts both endpoints with defragmentation on and none with it off.
  For the same input, combine `-z 'conv,ip,udp.port == 6000'` with
  `-z 'conv,ip,not udp'`. The first table counts 42 bytes and the
  second counts 3102 bytes across the other three frames. With
  `-o ip.defragment:FALSE` the totals are 1034 and 2110 respectively.
  Adding a UDP table does not change the IPv4 totals.
  `udp.length == 3008 && udp.checksum == 0x4f16` matches the completing
  frame as well. The oracle exercises these filters in all three modes.
- The tables keep one row per conversation, as tshark does; memory grows with the number of conversations (about 100
  bytes each), not with the capture.

## Statistics: `-z io,stat,<interval>[,<filter>...]` (issue #27)

All of this was found by running tshark 4.2.2 and 4.6.10 on random timelines, intervals and columns
(`tools/oracle/stats.py` compares the real corpora; the layout rules come from a random search that
compares `tshark -z io,stat,...` with oxishark byte for byte).

- **Field columns (#180).** On `corpus/loopback/http_keepalive.pcap`, with
  `-qn -z io,stat,0,COUNT(tcp.srcport)tcp.srcport`, the count is 24. On 4.6.10
  changing just the filter to `tcp` gives zero. Likewise `SUM(frame.len)` alone
  gives zero, while `SUM(frame.len)frame.len` gives 2172. For that explicit
  filter MIN/MAX/AVG give 66, 252 and 90 (integer division). A filter referencing the measured field enables it. With `-n -q -o ip.defragment:FALSE -r web/examples/varied.pcap`
  and `-z 'io,stat,0,SUM(ip.len)udp && (ip.len > 0)'` all five profiles
  give 28048. With the same file,
  `-z 'io,stat,0,SUM(ip.id)ip.id,MIN(ip.id)ip.id,MAX(ip.id)ip.id,AVG(ip.id)ip.id'`
  gives 13855014, 0, 64744 and 25897 on all five releases. The hexadecimal
  ID, flags and checksum displays contribute their unsigned numeric values.
  In the #227 example on `web/examples/varied.pcap`, all five versions
  give zero for `SUM(ip.len)udp` alone and 28048 alongside
  `SUM(ip.len)ip.len` or even `ip.len == 0`. A neighboring `ip.ttl`
  filter leaves the sum at zero. On `docs/samples/dns_basic.pcap`,
  adding `-Yip.len`, `-zio,stat,0,ip.len`, `-zio,phs,ip.len` or
  `-zconv,ip,ip.len` gives 96. With only `-Tfields -eip.len`, the sum
  stays at zero through 4.2 and becomes 96 on 4.4 and 4.6 with or
  without `-q`. See `tools/oracle/link_aggregates.py`. In an ICMP error with an outer IPv4 length
  of 56 and an inner IPv4 length of 28, `SUM(ip.len)ip.len == 28` counts
  both values. Add a second frame with length 28 and the sum is 112
  with integer average 37. The filter selects frames, then each value
  on that frame contributes. Width is updated after each frame. An outer
  length of 1034 and inner length 28 on the first frame leave MIN and AVG
  three digits wide (28 and 531). The title is at least as wide as
  the operator name, with an extra space on the left for odd padding.
  Width includes intermediate values. Lengths 1034 then 42 leave both MIN
  and AVG four digits wide, while reversing them leaves both three wide.
  With narrow columns the minimum table width is 30 plus the length of the
  duration for a whole capture (its seconds before rounding, at most five digits)
  and 25 plus the interval label's numeric width otherwise. A single spare
  character becomes two.
- **Interval.** Read like `strtod`, taken as microseconds rounded half up. An interval below 5e-7 (but not 0) or too large is an error
  (rc 1; rc 10 on 4.2.2). 0, a negative one or NaN: the whole capture is one row. So is an interval longer than the capture.
- **Interval equal to duration** (#305). For two frames 19.355676 seconds apart,
  `-z io,stat,19.355676` shows duration 19.4 and interval 19.3. The first row
  ends at 19.3. The next row contains the second frame and ends at 19.4 on
  4.0.17, 4.2.2, 4.2.6 and 4.4.19, or 38.7 on 4.6.10. The latter end label
  truncates twice the exact interval. A second row appears when the duration
  rounds up at whole-capture precision (three decimals below ten seconds,
  one otherwise), with exact ties down for this decision. For example,
  1.234500 gives one row, 1.234501 gives two. At 9.999999 the rounded duration
  gains a digit. Older releases leave the same padding after both headings,
  while 4.6.10 aligns the right borders. See `tools/oracle/io_dot.py`.
- **An integer interval written with a dot** (#178; `1.0`, `1.`, `2.0e0`, `0.9999999`, `1.0000000`; checked on a 19.355676 s capture with
  `tools/oracle/io_dot.py`, 13 spellings, exact tables). The decimals are counted as the characters after the dot (`2.0e0` has three, `2.00E+0`
  five), at most six, and only for an interval whose value is a whole number of seconds; `0.9999999` is rounded to 1 second and written with
  six decimals; `1.5`, `.5` and `2.5e0` print as before. **4.4.19 and 4.6.10** print the interval and the row labels with the decimals written
  (`Interval:  2.0 secs`, `| 0.0 <>  2.0 |`) and the duration with as many (`Duration: 19.4 secs`); `1.` prints as `1`. **4.2.2** prints
  every such interval with six decimals (`Interval:  3.000000 secs`, `|  0.000000 <>  3.000000 |`, `Duration: 19.355676 secs`) **and dies with
  SIGFPE (exit status 136, nothing printed) in roughly half of the runs**: `-z io,stat,1.0` on a 2-packet capture of 19.5 s, repeated
  20 times, gave status 0 and SIGFPE in turns, and on a 19.4 s capture 1.0, 2.0, 3.0, 5.0, 10.0 and 0.9999999 crashed in 35 to 50 % of 20 runs each, `1.` in 3 of 20; intervals
  like 0.5, 1.5, 2.5, 0.25 and 20.0 (not below the duration) never crashed in 20 runs each. The crash is not reproducible byte for byte, so
  **oxishark never crashes**: it prints the table 4.2.2 prints when it survives (and exits 0). Whether to imitate the exit status was decided
  against: a status that depends on a random event cannot be matched, and scripts that read the table need the table.
- **Rows.** `ceil(duration / interval)` rows. A frame goes to row `time / interval` counted from the first frame; one that falls
  on the last boundary (or beyond) is not counted at all (`io,stat,0` counts everything). Every column
  has a *current* row that only moves forward: a frame stamped before it (a capture out of time order) is counted in the
  current row, and only the frames that the filter of the column accepts move it (#1282). A frame stamped before the first
  frame takes the time of the last frame that any column counted. Up to 4.4 that time is one for all `io,stat` of a run;
  here every one has its own, as on 4.6 (not modelled). The duration is the largest relative time.
- **Times of `-t`** (#1507; `tools/oracle/table_times.py`, 400 random captures in four zones on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and
  4.6.10). `-t a`, `ad`, `adoy`, `u`, `ud` and `udoy` put the start of each interval in place of its two ends, under `Time` or `Date and time`;
  `-t d`, `dd` and `e` end with status 1 and `invalid -t operand. io,stat only supports -t <r|a|ad|adoy|u|ud|udoy>`.
  - **4.6** counts from the first frame, prints as many decimals as the interval has (cut, not rounded) and a `Z` for UTC. The column of dates is
    23 characters and the decimals wide. The column of a time of day keeps the width it has without `-t`, so the `Z` can stand one past it.
  - **4.0 to 4.4** print whole seconds and no `Z`. They count from a whole second: that of the first frame that a column counted, less the whole seconds
    of its relative time. A frame at 21.1 s in a capture that begins at 20.9 s makes the first interval start at 21. The column of dates is at least 21
    wide, its rows are not padded, and the heading of `-t u` has neither its line break nor the word `Time`.
  - **No frame counted:** 4.0 to 4.4 count from 1970. 4.6 prints a time that was never set (`1970-01-01 00:00:01.(11474836Z`);
    oxishark prints the times of the intervals there.
- **Frames.** Every frame of the capture counts, whatever `-Y` says (tshark ignores it), `-c` limits it. A column is `Frames and bytes`,
  with an empty filter or a display filter; the bytes are `frame.len`. Commas split the columns (4.6 keeps `{a,b}` together).
- **Layout.** The table is drawn between `=` lines whose width follows the widest of: the interval label, the
  columns (`Frames` at least 6 wide, `Bytes` at least 5, wider with the counts), and the longest filter text (wrapped
  at width - 11). The interval label has as many decimals as the interval (4.6 keeps written decimals such as `1.0`).
  4.2.2 prints `Duration: 2.     0` for whole-second intervals (`%d.%6d`), 4.6 `2.000000`; 4.2.2 labels the columns
  `Col 1:`, 4.6 `Col  1:`; text rounding is half down in 4.2.2 and half up for the duration in 4.6. The full set of rules
  is in `crates/oxishark-core/src/iostat.rs`. A whole-capture table narrower than 34 is drawn 35 wide (34 stays).
- **Frames the tap never sees.** A capture cut within an ICMP error quote can
  suppress the `io,stat` tap independently of the conversation taps (#176).
  For non-initial IPv4 fragments in the two generated nested captures, a
  complete IP header suffices. With just 8–23 bytes of an IPv6 header on the
  wire, the tap counts the frame from eight captured bytes. With 24–39 on
  the wire it needs 24. Run `python3 tools/oracle/quoted.py` to compare one
  frame per second using `-q -n -z io,stat,1`.
- **Data of a UDP datagram that no protocol of the port reads** (#204, #1355; 4.2.2, 4.4.19, 4.6.4 and 4.6.10). The heuristic
  dissectors read its first bytes, and a capture that ends before what one of them wants makes the frame `_ws.short`
  (`eth:ethertype:ip:udp:_ws.short` in `io,phs`; `frame.protocols` names the dissector). In a quote it is the same, and
  the tap does not see the frame. Of a payload of `n` bytes have to be there:
  - up to 3 bytes: one; from 4 on: 4 (`wg`); from 102 on: 6 (`wol`);
  - more than 12, with an operation code of zero where a DNS message has it (bits 3 to 6 of the third byte): 10 (`dns`), and 12
    if the numbers of questions, answers and authority records are possible: for a query 1, 0 and 0, for a response at most 1, 100
    and 10. Not with `--disable-heuristic dns_udp`;
  - from 4.4 on a first byte in 0x20-0x3f needs more (`dtls`), by groups of four values. When every byte after the first is
    zero (the third may be non-zero): 0x20-23, 0x28-2b, 0x30-33, 0x38-3b need the whole payload up to 16 bytes (16 above);
    0x24-27 and 0x34-37 need 4, 5, 5, 7, 7, 9 (9 to 14 bytes), 15 (15, 16), 16 above (4 with a non-zero third byte); 0x2c-2f
    and 0x3c-3f need 4, 5, 6, 6, 8, 8, 10 (10 to 15), 16 above. With other non-zero bytes (0xff and 0x41 tails were tried)
    those need min(n, 13), 4 and min(n, 5). Later bytes matter in more ways than this.

  Not modelled: a DTLS record (first bytes 0x14 to 0x1a and 1), a packet that looks like RTCP, DCE/RPC. Among 57,000 cuts of
  random data that is one short frame in 130. A port decoded as `data` has no heuristics: one byte is enough.
  `tools/oracle/udp_cuts.py` compares the rest.
- DNS, mDNS and LLMNR read the transaction ID first, so a payload of 2 or 3 bytes needs 2 of them (#1355).
- The frames that `-Y _ws.short` selects because of what an ICMP error quotes are the frames that the tap does not see (#1345;
  4.2.2, 4.4.19, 4.6.4 and 4.6.10). So it matters where tshark reads. A quoted TCP segment has to be there up to the last
  option it reads (see "What is read of a TCP option" in this file). Its data may be missing as a whole; on a port without a
  protocol the first four bytes have to be there otherwise. The same holds for the data of a quoted UDP datagram: nothing, or
  what the protocol of the port reads.
- For link headers, `tools/oracle/link_aggregates.py` compares four
  columns per field on seven synthetic captures. On `radiotap.pcap`,
  `SUM(radiotap.length)radiotap.length` gives 611 over 47 occurrences
  and `SUM(radiotap.flags)radiotap.flags` gives 16 for the single
  occurrence of `0x10`. The same input gives 37 frames with
  `-z io,stat,0,wlan.fc.type` but zero with
  `-z 'io,stat,0,COUNT(wlan.fc.type)wlan.fc.type'` on 4.0.17, 4.2.2,
  4.2.6, 4.4.19 and 4.6.10. The discrepancy for this field and
  `wlan.fc.subtype` is open in #180.
- Not done: `LOAD(field)`, unrestricted aggregate filters and field types.
- For two packets spaced 123456.5 seconds apart, `-q -n -z io,stat,0.5` draws a
  39-character frame with 246913 data rows in 4.2.2 and 4.6.10. The interval
  column reserves up to five digits before the decimal point. In 4.2.2 and
  4.4.19, longer values spill into the margin and extend the row. In 4.6.10
  they first consume the space next to the vertical rule. Longer filter
  descriptions widen the outer table independently. See `tools/oracle/long_io.py` (#179).

## Capture overview (#27)

`capinfos -T -r -c -d -u -a -e -S corpus/loopback/http_keepalive.pcap`
on 4.6.10 reports 24 packets, 2172 bytes and 0.001947 seconds. The
summary comparison in `tools/oracle/summary.py` independently reconstructs
the totals, TCP streams and event references from TShark fields. Across
the five example captures, the seven selected analysis flags occur six
times in 4.0.17, 4.2.2, 4.2.6 and 4.4.19, and seven times in 4.6.10.

## Corpus limitations

The hand-made corpus: 20 files, plus random sets (`gen_random.py`) and edge cases (`gen_edge.py`, part of it committed as
`corpus/synthetic/edge_seed100.pcap`). This is not a corpus for a public metric. For that you need hundreds of files of different protocols,
each with a verified license.

The rules for "malformed" frames were tuned against divergences on `generated` and `edge`; an honest test of generalization is fresh
seeds (`python3 tools/corpus/gen_random.py corpus/gen3 7`, `gen_edge.py <directory> N`). On the fresh seeds `edge_seed11..26` and
`gen_random` 7 and 8 there are no divergences, apart from a remainder in HTTP (frames with an empty `Host`; the header line continuations of that list are done, #759).

### Release differences of `-G values` (#747)

Observed with `tshark -G values`, restricted to the fields oxishark lists (tshark 4.0.17, 4.2.6, 4.4.19, 4.6.4 and 4.6.10):

- **4.6.4 and 4.6.10** differ in one table: `tls.handshake.sig_hash_alg` has the 16 GREASE values (0x0a0a, 0x1a1a ... 0xfafa) only on 4.6.10, listed after `0x91c slhdsa_shake_256f`. In `crates/oxishark-filter/src/values.txt` the first column of a row may also hold a release token: `4.6.4` (4.6.0 to 4.6.9, the profile `V46Early`) or `4.6.10` (4.6.10 and newer, `V46`). A row marked `4.6` is for both. The release is chosen by `OXISHARK_COMPAT` as above: `4.6.4` selects the first, `4.6.10` and a bare `4.6` the second (a bare `4.6` keeps meaning the newest).
- **4.4.19** has the same rows as 4.6.4 but lists the tables `tls.handshake.extensions_supported_group`, `extensions_key_share_group`, `extensions_key_share_selected_group` and `server_named_curve` in another order (for example `0x2f00 p256_frodo640aes` before `0x200 MLKEM512`). oxishark keeps the 4.6 order; `tools/oracle/reports.py` compares those four tables of 4.4 as sets and everything else in order.
- **4.2.2 and 4.2.6**: 4.2.2 has `tls.handshake.sig_hash_hash 7 SM3` and `tls.handshake.sig_hash_sig 4 SM2`, 4.2.6 does not. The file marks them `4.0,4.2`; `reports.py` skips exactly these two rows on 4.2.6.
- **4.0.17**: `reports.py` stops before the values at `-G fields` (a `ber` protocol row), an older difference not related to values.

## Differences between tshark versions

Comparison runs against whichever tshark is in `PATH` (4.2.2 locally, 4.6.4 in CI; 4.6.4 and 4.6.10 were unpacked from packages only for comparison); `generated` is 100% on all three.
Differences of 4.6 from 4.2.2 that we replicate (marked **[4.2]**/**[4.6]** in the rules above):
TCP shorter than 16 bytes; an ICMPv4 error inside an error (up to 4.6.10 inclusive); IPv4 options with a truncated header; TCP option 21 (up to 4.6.10); a DNS record with a data length beyond the
capture limit; ports 853, 5678, 21105, 21106 / 502, 2002, 2003, 3702, 4059, 6277, 7010, 7943, 8472, 30511 in the UDP dissectors;
in `-T fields`: exit code 14 instead of 2 on a truncated file (4.4.19 still gives 2), value escaping and field names (below; these two are already in 4.4.19). 4.6's `-T fields` also
doubles the backslash: the oracle (`tools/oracle/tshark_table.py`) normalizes this to the 4.2 form when comparing the table, while in the flag
check our output must match byte for byte.

The oracle (`tools/oracle/compare.py`) compares text as is: it used to lowercase everything and trim whitespace,
and now case, whitespace and escaping are significant (numbers in `0x...` are still converted to decimal).

## Command-line flags (found by cross-checking with `tools/oracle/flags.py`)

### Ethernet bounds from pcapng packet flags (#472)

Run `python3 tools/oracle/packet_fcs.py`. In a 71-byte Ethernet frame
from dns_basic.pcap, packet flags 0x80 declare four FCS bytes. Both
`frame.len` and `frame.cap_len` still show 71. The DNS name disappears
and `-q -z io,phs` shows `_ws.malformed` below DNS. With reported length
75 and captured length 71 the same bytes include the full name.
Cutting one to three bytes from the original frame leaves a partial FCS
and adds `_ws.short` after the DNS exception. A cut of exactly four
leaves no FCS bytes and no second exception. Other trailer protocols
can contribute their own diagnostics (#477).

### Boolean preferences

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, `-G defaultprefs` reports
`ip.defragment`, `ipv6.defragment`, `tcp.desegment_tcp_streams`, `tcp.analyze_sequence_numbers` and
`tcp.relative_sequence_numbers` as TRUE. On synthetic/tcp_back_fast.pcap,
`-o tcp.analyze_sequence_numbers:tRuE` and a leading space before TRUE
enable analysis. Empty values, 1, yes and TRUE with a trailing space disable
it. Omitting the colon exits 1 with `Invalid -o flag "tcp.analyze_sequence_numbers"`.
With `-G currentprefs -o tcp.analyze_sequence_numbers:FALSE`, 4.6.10 prints
`tcp.analyze_sequence_numbers: FALSE`. Putting the override first gives the
same result. A second override of TRUE restores the commented default line.
In 4.0.17, 4.2.2, 4.2.6 and 4.4.19 the report keeps the commented default,
and putting `-o` first or using `-Gcurrentprefs` exits 1 with
`-G only valid as first option`. The default report ignores changed values.
With `-G currentprefs -o ip.defragment:FALSE` the 4.6.10 report prints
`ip.defragment: FALSE` above the TCP preferences. A leading space before
TRUE keeps the default, while a trailing space disables defragmentation.
Compare the fragment tables in `tools/oracle/udp_fragments.py`.
See `tools/oracle/preferences.py`. Unknown names are a separate gap in #60.


Everything below was verified on a real tshark. Cases where 4.2.2 and 4.6 differ are run by the oracle on both versions (previously only on 4.2.2):
oxishark imitates the chosen version.

- **`-T fields`:** an empty cell for an absent field (without quotes even with `quote=d`). Quotes
  wrap the whole value (with `occurrence=a` and several values, a single pair of quotes).
  `-E bom=y` prints a UTF-8 BOM even if there are no frames; `header=y` prints the header even with no frames.
- **Repeated `-e`:** `-e a -e b -e a` fills in only the *last* of identical columns, the others are
  empty (the header still prints all the names). We replicate this.
- **`-E` values are read by their first character:** `header=yes` is `header=y`, `quote=dd` is `quote=d`;
  case matters (`header=Y` is an error), an empty value is an error (exit code 1). `separator`/`aggregator`
  take one byte (`ab` gives `a`, a multibyte character is cut to its first byte).
  `separator=/t` is a tab, `/s` a space; any other `/x` gives a backslash `\`. `aggregator=/s`
  is a space, `/t` is also a backslash. The default aggregator is a comma.
- **`-c N`:** parsed like `strtol` (`+2` and ` 2` are allowed); `0`, a negative number, a non-number, or more than
  2147483647: an error with exit code 1 (different messages). With a repeated `-c`, the last wins.
  `-c` stops reading before a damaged tail: on a truncated file `-c 1` gives exit code 0.
- With `-nlQ -r - -T fields -e frame.number` and `corpus/synthetic/tcp_http.pcap` written to a pipe,
  the first row arrives before the writer closes stdin on 4.2.2, 4.4.19 and 4.6.10. The `-l` switch flushes
  each printed packet. With saved captures, `-Q` alone suppresses packet summaries and keeps explicit field output.
- **`-q` with `-T fields` disables nothing** (in 4.2.2 the rows are still printed). Without `-T`, `-q` is silent.
  `-n` has no effect on `-T fields`. The clusters `-nq`, `-c1`, `-Tfields`, `-eip.src` are parsed like getopt.
- **A field tshark does not know** (including `IP.SRC`, `a,b`; **[4.0-4.2]** also `ip.src `, `ip.src#1`, an empty name): exit code 1 and
  `Some fields aren't valid`. **[4.4, 4.6]** tolerate spaces around the name, an empty name (an empty column) and `name#N` (the Nth protocol layer, counting from 1: the IP quoted in an ICMP error is layer 2; all values of the layer go through the aggregator,
  `#0` is empty, N up to 2147483647, no spaces or sign); `#1`, `name#`, `name#1#2`, `name#-1` are errors. `-e` without `-T fields` and `-T fields` without `-e`: exit code 1. An unknown `-T`: exit code 1;
  `-T Fields` too (case matters). A positional argument is a filter, an error with code 4 (ours is 2: not supported).
- **Read exit codes:** the file is missing, is a directory, or the format is unrecognized or truncated inside
  the file header: **3**. A file cut off mid-record: the frames before the cut are printed, exit code **2** **[4.0-4.4]** or **14** **[4.6]**.
  Only a pcap header (24 bytes): exit code 0, the header (if requested) is printed. Empty stdin: exit code 0, the header and BOM are present.
- **Compressed captures** (observed with tshark 4.6.4, `tshark -r f.pcap.gz` / `f.pcap.zst`, the compressed
  cases of `tools/oracle/flags.py`: each synthetic file compressed whole, and in two members/frames split in the
  middle or on a record boundary, then cut inside the second member/frame or with a flipped bit in its last
  checksum byte): an intact archive prints exactly what the uncompressed file prints, exit code 0. A flipped
  bit in the gzip CRC-32 or ISIZE trailer: every frame is printed, exit code **14**. A flipped bit in a zstd
  content checksum: exit code **14**, and the frames of that frame's last block are missing (`edge_seed100.pcap`
  in two single-block frames prints only the 562 frames of the first). A `.zst` cut inside its second frame,
  when the first frame ends on a record boundary: the first frame's frames are printed, exit code **0** (no
  truncation is reported); a cut that leaves a partial record gives the cut-record exit code. A `.gz` cut
  inside its second member gives the cut-record exit code even when the first member ends on a record boundary.
- **LZ4 frames (#55).** Run `tools/oracle/lz4_input.py` on 4.0.17, 4.2.2,
  4.2.6, 4.4.19 and 4.6.10. A frame with literal sequences or stored blocks
  yields the plain capture rows. Splitting the stream at byte 57 across two
  frames works even inside a packet, both via stdin and from a file named
  `archive.bin`. The CLI detects the standard magic `04 22 4d 18`.
  Removing two bytes of the end marker on the literal DNS fixture retains
  both rows. TShark exits 0 up to 4.2.6, 2 on 4.4.19 and 14 on 4.6.10.
  These results are for pipes. A regular file redirected to stdin on
  4.4.19 gives exit 3 without rows instead (#420). Truncating the literal
  block by five bytes (nine including the end marker) gives no rows and
  exit 0 up to 4.2.6, exit 3 from 4.4. A bad header checksum gives exit
  2 on 4.0.17 and 3 on later releases. The read-only CLI follows the
  pipe results for simple independent blocks. The decoder, summary and
  capture writer keep strict errors.
- **Partial stored blocks (#421).** With the same DNS capture in a
  stored block (descriptor `60 40 82`), drop the last nine bytes.
  `-nr- -Tfields -eframe.number` prints frame 1 and exits 2 through
  4.4, 14 on 4.6. At exactly 111 payload bytes, the end of packet 1,
  4.0 and 4.2 exit 0. One more byte restores the error. At 24 bytes
  the same distinction holds without rows. With only 4 to 23 bytes of
  pcap header, 4.0.17 exits 2 and the others exit 3. The read-only CLI
  recovers the first independent stored block with this exact descriptor,
  bounded at 64 KiB. Checksummed and subsequent blocks remain strict.
- **Known oxishark differences:** a field we cannot handle but tshark knows is an error for us too
  (not an empty column): a silently empty column would distort the comparison. Our error message
  texts are our own; the exit code and stdout match. Without `-T` the output is the [packet list](#the-packet-list-text-tabs-and-psml-61).
- **[4.4, 4.6] Value escaping in `-T fields`:** the backslash is doubled; with `quote=d` the quote is doubled (`""`), with `quote=s`
  `'` is doubled; without quotes a `\` is placed before the separator in a value (`a\,b`, and an aggregator equal to the separator is also escaped).
  **[4.0-4.2]** escapes nothing.
- **An empty field value** (`Host:` with no value) in a list of values gives an empty slot (`a,,b`), it is not skipped.

## Comparison with several versions (4.0.17, 4.2.2, 4.2.6, 4.4.19, 4.6.10)

Report: [tshark-versions.md](tshark-versions.md) (generated by `make oracle-versions`, issue #37). Where all versions agree
and we differ (`we-differ`) it is our bug; there are no such cells at the moment. Disputed places, where the versions
disagree among themselves and are not worth chasing: `tcp.*` on frames shorter than 16 bytes, `dns.*`, `ip.dst`,
`ip.version`/`ip.hdr_len` in corner cases (4.6.10 against the rest), `http.*` in non-standard requests (only 4.0.17
dissects them). 4.4.19 is a mix (issue #68): in flags it behaves like 4.6 (`field#N` name syntax, blanks and empty names, escaping in
`-T fields`), but it dissects like 4.2 and exits with 2 on a truncated file. This is the `V44` profile; before it,
`OXISHARK_COMPAT=4.4` selected the 4.2 profile and about 9% of the flag runs differed from 4.4.19.

## Frame selection on the edge capture (#726)

With `corpus/synthetic/edge_seed100.pcap` on standard input, run
`tshark -nr- -Y _ws.malformed -Tfields -eframe.number` and repeat with `_ws.short`.
The [4.6.4 comparison at 477b9dfb](https://github.com/vchernoy/oxishark/actions/runs/52383134078/job/162028698114)
recorded these selections with default reassembly. Both oxishark evaluators agreed.

| Filter | TShark frames | oxishark frames | Missing from oxishark | Extra |
| --- | ---: | ---: | --- | --- |
| `_ws.malformed` | 98 | 92 | 120, 155, 160, 162, 179, 182 | none |
| `_ws.short` | 878 | 877 | 178 | none |

`python3 tools/oracle/filters.py all` reports the remaining differences separately from
the fixed score. On 4.6.4 it rejects any new missing or extra frame even if the counts
stay the same. Remove resolved frame numbers from `EDGE_MISSING` when fixing them.
Other versions retain the targeted IPv6 UDP and TCP SACK checks.

## Damage in headers, options and lines (#726)

Swept with tshark 4.2.2, 4.4.19, 4.6.4 and 4.6.10 on generated packets, one kind of damage in each
(`tools/oracle/malformed_items.py`: 270,000 frames, the same frames in `-Y _ws.malformed` and `-Y _ws.short` on all four).
An **expert item** of the group "Malformed" selects the frame and leaves no node in `-z io,phs`. An **exception** ends the
dissection, and the node `_ws.malformed` or `_ws.short` stands at the end of the chain.

- **IPv6 header.** An ICMP or ICMPv6 error that quotes 1 to 39 bytes of one, also behind an IPv4 header, has an item, whether the
  packet is short or its quote. An ICMPv6 error that quotes nothing is an exception. A tunnel or GRE header with nothing behind it is
  complete.
- **802.3 length** (#1379), also behind 802.1Q tags, not behind 802.1ad. The marks alone; LLC and what it carries are no nodes
  of the hierarchy yet (#550). A frame is malformed whose length counts fewer bytes than these, or that ends before them:
  - the LLC header: three bytes, four if the lowest two bits of the control byte are not both set;
  - SNAP (0xaa 0xaa): five more;
  - a spanning tree message (DSAP 0x42, control 3 or an even one), unless nothing follows the header: 35 bytes for type 0, 36 for
    type 2, four for any other type. The version does not matter. Not done: the instances of a multiple spanning tree (type 2, version 3
    or 4, 102 bytes or more), IPX, NetBIOS, SNA, OSI and other LLC protocols;
  - up to 4.2 any length beyond the end of the frame, behind a tag on all releases.

  It is short when the capture ends before the last byte that the length counts, or, with an FCS, before the end of the frame.
- **HTTP, empty line.** One CRLF in front of a message has an item, also between two messages of a segment and in front of data that
  starts no message. The byte behind it has to be printable ASCII, and more than that one byte has to follow. A message that needs the
  next segment has none: tshark puts it together from its first line on, without the empty line. Behind a lone line feed or two CRLFs
  tshark sees no message.
- **HTTP, two lengths.** A valid `Content-Length` and any `Transfer-Encoding` in one message, in either order. The item belongs to the
  second of the two lines, so a message that is cut behind it has it too.
- **SSDP.** The same two. A cut datagram is `_ws.short` when nothing or one byte of it was captured, or a first line that ends in CR
  (4.0 takes such a line as it is). Data in a conversation of SSDP can have an item too, see "SSDP conversations" below.
- **TCP header.** A header length above the size of the segment is an item, however much was captured, but not in a fragment. A SACK option that
  ends inside a block has one when the block has begun, also in a header quoted in an ICMP error. An option that ends behind the segment is
  `_ws.malformed` and not `_ws.short`, also when the capture ends inside it.
- **ICMPv6 types.** A type that tshark does not know needs one byte behind the checksum. The records of an MLDv2 report are read up to the
  end of the message, whatever number it announces, and the sources of a query as many as announced. One that does not fit is an exception.
- **Options of neighbor discovery.** A length of zero is an item, and so is an option that is longer than its layout: 8 bytes for types 5, 7, 8, 26
  and 36, 16 for 13 and 33, 24 for 17, 18, 23, 24, 34 and 35, 32 for prefix information (3). Type 6 (NBMA shortcut limit) always has one.
  Lists of addresses (9, 10, 25) are read in steps of 16 bytes: one that ends inside an address is an exception when the message ends there
  too.
- **UDP.** Over IPv6 a length of 0 is an item when fewer than eight bytes are there.
- **ICMP errors in ICMP errors** have an item on 4.6.10 only; the releases before it dissect the inner one. A redirect has the item only when
  it quotes something. The other types with a length byte need four bytes of their quote for it; a message that ends before them is malformed
  too, but a whole first fragment is not (#1274).

Not modelled: certificate options (11) and options 16, 20, 21, 29 and 30, whose rules differ between the releases; the messages of Node
Information, Inverse Neighbor Discovery, FMIPv6, HMIPv6 and RPL; protocols behind an IPv6 header with a payload length of 0. A
redirected header (option 4) is not dissected. A few cut HTTP segments have another chain in `-z io,phs` (#1328).

## Capture cuts at a malformed TCP SACK option (#726)

On `corpus/synthetic/edge_seed100.pcap`, the [TShark 4.6.4 comparison](https://github.com/vchernoy/oxishark/actions/runs/52126025853/job/161181751713)
shows frames 680 and 681 in `-Y _ws.malformed` and excludes both from `-Y _ws.short`.
The 32-byte TCP header has a six-byte SACK option at offset 24. Both captures
contain the entire option (30 and 31 TCP bytes captured), even though the header
continues beyond the snapshot. Compare `-nr- -Tfields -eframe.number` with each
filter on frames 676–682 using `python3 tools/oracle/filters.py all`.

## Capture cuts inside ICMP error quotes (#726)

On `corpus/synthetic/edge_seed100.pcap`, [TShark 4.6.4](https://github.com/vchernoy/oxishark/actions/runs/52126025853/job/161181751713)
selects frames 918–945 and 994–1041 with `-nr- -Y _ws.short -Tfields -eframe.number`.
These destination-unreachable messages have a complete eight-byte ICMP or ICMPv6 header.
The snapshot contains 0–27 bytes of the quoted IPv4/UDP packet or 0–47 bytes of
the quoted IPv6/UDP packet. Run `python3 tools/oracle/icmp.py` to compare both ranges.

## Unreassembled data in display filters (#1281)

`-Y _ws.unreassembled` selects the packets with data that goes on in another one which is not put together: the first
fragment of a datagram with `-o ip.defragment:FALSE` or `-o ipv6.defragment:FALSE`, and a DNS or HTTP message cut by the
end of a segment with `-o tcp.desegment_tcp_streams:FALSE`. In `web/examples/reassembly.pcap` the latter gives frames 4,
5, 9 and 18 on 4.2.2, 4.4.19 and 4.6.10; without the option there is none. The filter oracle compares six captures. The
frames are those whose last node in `-z io,phs` is `_ws.unreassembled`, so what is missing there is missing here: a TLS
record cut by a segment, and protocols that are only named by their port.

## Malformed expert items in display filters (#726)

The [4.2.2 observations in #726](https://github.com/vchernoy/oxishark/issues/726) include
`web/examples/bad.pcap` frame 108. Its Ethernet type selects IPv6, but its version nibble is 4.
It matches `-Y _ws.malformed` and appears as “Bogus IPv6 version” in `-q -z expert` without
a corresponding exception in the protocol hierarchy. On the dedicated IPv6 link type, the
[same check](https://github.com/vchernoy/oxishark/issues/726#issuecomment-8100085011)
with `-Y _ws.malformed` found four matches in `rawip_229.pcap`
and 36 in `rawip_229_malformed.pcap` under `corpus/synthetic/`.

The same [4.2.2 report](https://github.com/vchernoy/oxishark/issues/726) records three more
`-Y _ws.malformed` matches on `web/examples/bad.pcap` without hierarchy exceptions.
With `-q -z expert`, frame 109 reports a length past the payload end (the VLAN length is
40 with 36 bytes remaining). Frames 110 and 111 report UDP lengths 3 and 65535, respectively
below the eight-byte header size and above the 37-byte IPv4 payload. The filter oracle checks
each frame separately against the binary and both OxiShark evaluators.

For the IPv6 UDP cases in `corpus/synthetic/edge_seed100.pcap`, compare
`tshark -nr corpus/synthetic/edge_seed100.pcap -Y 'frame.number in {79, 83, 85, 87, 89, 91, 99}' -T fields -e frame.number -e ipv6.plen -e udp.length`
and repeat with `&& _ws.malformed` inside the filter. Frames 83, 85 and 87 declare
UDP lengths 5, 1 and 2. Frames 79, 89 and 99 declare 100, 65535 and 65535 bytes
in IPv6 payloads of 41, 41 and 40 bytes. Frame 91 is a control for the IPv6
zero-length rule described above. The filter oracle checks the six nonzero
length errors separately, leaving other edge-corpus differences visible in #726.

The [TShark 4.6.4 diagnostic run](https://github.com/vchernoy/oxishark/actions/runs/52525981137/job/162507420727)
also reports an invalid UDP length relative to the IP payload for frames
160, 162, 179 and 182 of the same capture. Decode the packet headers and original
frame lengths: the IP payload and UDP length agree with each other, but both
exceed the reported payload on the wire.

| Frame | IP version | Declared UDP bytes | Reported IP payload bytes |
| --- | --- | ---: | ---: |
| 160 | 4 | 57 | 18 |
| 162 | 4 | 62 | 57 |
| 179 | 6 | 84 | 31 |
| 182 | 6 | 57 | 32 |

Each has equal captured and original frame length. In contrast, frame 178
declares 38 UDP bytes and has 38 bytes of reported IP payload but only 15
captured. That snapshot cut alone is not a UDP length contradiction. The
UDP length check uses the smaller of the IP-declared and original wire
payload sizes, not the captured size. The oracle requires all four UDP length
frames to match the 4.6.4 malformed selection and permits no new extra frames.
The earlier comparison table remains the historical pre-fix measurement.

The [subsequent 4.6.4 reference diagnostic](https://github.com/vchernoy/oxishark/actions/runs/52542433273/job/162563843437)
reports a short TCP header as a Malformed-group expert item on frame 120 of
`edge_seed100.pcap`, without a hierarchy exception. The Ethernet frame has
60 captured and original bytes. IPv4 claims 60 bytes but only 46 are on
the wire; of those, 26 remain after the IP header. The TCP data offset
declares 28 bytes. The option walk stops on its length checks without
an exception. Test the original frame with
`tshark -nr corpus/synthetic/edge_seed100.pcap -Y 'frame.number == 120 && _ws.malformed' -T fields -e frame.number`.
The independent fieldless presence check must not change the hierarchy;
a snapshot cut or fragment is not proof of a malformed wire header.
The 4.6.4 frame-set regression now requires frame 120 too. Other reference
profiles and the OpenVPN cases remain to be measured separately.

The [next 4.6.4 oracle](https://github.com/vchernoy/oxishark/actions/runs/52569239873/job/162656874949)
leaves just two edge frame-set misses (97/98 malformed, 877/878 short,
no extras). Both reference protocol chains end in `openvpn`. Frame 155
matches `_ws.malformed` with the expert message "Malformed Packet (Exception
occurred)"; frame 178 matches `_ws.short` without expert fields in the
selected-field diagnostic. The original PCAP records give the following
captured/reported UDP payload lengths (after the eight-byte UDP header).

| Frame | Captured payload | Reported payload | First payload octet |
| --- | ---: | ---: | --- |
| 155 | 76 | 76 | 0x3f |
| 178 | 7 | 30 | 0x83 |

Both have IPv6 UDP destination port 1194. These observations do not establish
a general OpenVPN length rule. `tools/oracle/openvpn_evidence.py` records
`-Y 'frame.number == N' -V` and `-q -z io,phs,frame.number==N` on the
unchanged committed capture and separately sweeps complete-wire and
snapshot boundaries using artificial UDP controls. The partial second
template has zero-filled synthetic bytes, not reconstructed original
payload. This reference-only diagnostic does not alter the comparison gate
or implement an OpenVPN dissector.

The [actual 4.6.4 verbose and boundary output](https://github.com/vchernoy/oxishark/actions/runs/52590407632/job/162730480124)
shows that frame 178 stops inside OpenVPN with a capture-truncation
exception. Both artificial templates (opcode 7 and unknown opcode 16)
enter the protocol after the first octet; 1–8 on-wire payload bytes are
malformed, while the same captured lengths from a longer reported
payload are short. A zero-byte snapshot of a non-empty payload throws
short before entering OpenVPN. The UDP port-selected implementation
checks the one-byte opcode/key ID and eight-byte session ID for these
two opcode classes, using captured and reported lengths separately.
The 4.6.4 oracle gates those 36 artificial boundary cases and no longer
allows frame 178 to be missing from the short selection. The default
4.6 profile uses the same structural boundary; other versions were not
measured. This is not a full OpenVPN dissector: frame 155's observed
20-byte HMAC, replay fields and claimed 60-element packet-ID array
require further layout evidence. Later reads and other opcodes are
outside this change.

To distinguish possible control-message layouts, the same reference-only
diagnostic additionally generates 127 artificial cases on separate UDP
source ports. It varies byte 37 of frame 155's payload (the observed
array-length location) and independently byte 9 after the session ID.
Complete-wire cuts and snapshots use the same prefixes. Additional controls
have an explicit count, packet-ID array and tail, with and without a
proposed 20-byte authentication prefix and replay ID/time. These are byte
controls, not authenticated or valid-message claims. The requested field
names (`openvpn.hmac`, `openvpn.mpidarraylength`, `openvpn.mpidarrayelement`,
`openvpn.rsessionid`, `openvpn.mpid`) are from the public
[OpenVPN display-filter reference](https://www.wireshark.org/docs/dfref/o/openvpn.html).
The diagnostic prints the exact field cells (including empty cells) and
separate malformed/short selections for every case, or reports unavailable
evidence. This extends the experiment, not the implementation or agreement
gate; actual results must be observed before choosing a layout rule.

The [4.6.4 run of those 127 cases](https://github.com/vchernoy/oxishark/actions/runs/52631387998/job/162870528846)
records capture SHA-256
`4cb7d5433ba3aae714f36e7055808145b16cc332571f58e345d62ae292b22d4d`.
For the edge prefix the reference reports the 20-byte HMAC and the count
at offset 37, including the following independently selected exceptions:

| Artificial frame | Count at offset 37 | Captured / reported payload | Reported array elements | Malformed | Short |
| --- | ---: | --- | ---: | --- | --- |
| 42 | 8 | 74 / 74 | 8 | no | no |
| 65 | 10 | 74 / 76 | 9 | yes | no |
| 77 | 60 | 76 / 76 | 9 | yes | no |

Changing byte 9 to zero in the unchanged edge tail produces no HMAC,
count 0 (frames 89–91); changing it to 2 or 255 with the same tail still
produces a HMAC and the offset-37 count (frames 92–97). The explicit
plain-shaped controls with counts 1, 2, 9 and 10 report no HMAC, the
offset-9 count and their constructed array elements. The auth-shaped
controls, whose first proposed HMAC byte is zero, also report no HMAC
and count 0 (frames 113–127). Thus the two potential layouts cannot be
chosen just by whether byte 9 is nonzero or by the presence of a proposed
authentication prefix. The original edge capture now agrees on all
878 short frames, with frame 155 the only missing malformed frame
(97/98, no extras).

The next reference-only selector matrix varies the candidate plain count
at offset 9 and the four following octets (the apparent first array
element) independently, keeping the alternate count, other edge bytes
and length fixed; separate controls vary reported/captured length and
the alternate count. Plain-shaped messages with an explicit first ID,
remote-session ID and message ID are compared with padded copies
carrying a count at offset 37. These are artificial controls for observed
field choice, not a proposed heuristic or a guarantee about authentication.
The same exact field/exception queries are used, with a separate capture
digest and case labels. No agreement gate or production code changes
until actual reference results justify them.

The [4.6.4 selector run](https://github.com/vchernoy/oxishark/actions/runs/52642036648/job/162906149063)
measured all 104 cases, capture SHA-256
`fbf048a2e23dd59628d7619f3af64ac7f47489189077433930ac09dfede9d6a0`.
With a nonzero count at offset 9, first-ID values `0001c00c`,
`00ffffff` and `ffffffff` produced the HMAC and offset-37 count.
Values `00000001`, `0000ffff`, `00010000` and `01000000` did not.
Count zero produced no HMAC for all ten tested IDs. The two contrasting
IDs retained their layout choice when the alternate count was changed
and when the explicit-ID controls were padded. Complete-wire short
prefixes and snapshot cuts had different malformed/short outcomes.
The original capture still differs only at malformed frame 155.

This suggests a testable hypothesis, not a protocol guarantee: the
reference selects the alternate layout for a nonzero count and at
least three nonzero octets in the apparent first ID. The hypothesis
matches HMAC presence in all 60 complete edge-prefix cases of that run
(frames 1–60); the length and tail constraints remain open. A separate
295-case reference-only matrix tests every zero/nonzero position mask,
four nonzero magnitudes, mixed-magnitude and count-zero controls, and
two tails for identical five-byte prefixes. It records raw field and
exception observations before counting matches, counterexamples and
indeterminate rows against that hypothesis. Its synthetic capture
digest is `4ba2587ed61b6a00edb1d42911e56dfb0b5d5dcd479e05d576a6fdba2e0ed58f`.
No production rule or compatibility gate depends on this diagnostic.

The [4.6.4 byte-pattern run](https://github.com/vchernoy/oxishark/actions/runs/52650538689/job/162934755625)
falsified the three-nonzero-octet candidate (253 matches, 42
counterexamples, no indeterminate rows). A revised candidate, fitted to
those same 295 observations, is a nonzero byte 9 and at least two nonzero
bytes among offsets 10–12, regardless of offset 13. All 295 measured HMAC
presence cells fit that candidate; this is not independent validation.

A new 288-case holdout varies the session/key bytes and tail, uses counts
0, 3, 128 and 254, all eight first-three-byte masks, two fourth-byte values,
two alternate counts (0 and 7), and two complete lengths (43 and 83).
The remaining 32 cases compare short complete-wire inputs with snapshots
of the same prefix; these are logged but excluded from the candidate score.
The capture SHA-256 is
`c60f698e2c11375a39e3fdee278ad4bd9962c20574d16ad0d4097080bbfce272`.
The field/exception queries must all succeed before reporting the score;
an unexpected or missing count is indeterminate, not a plain-layout match.
The [4.6.4 holdout run](https://github.com/vchernoy/oxishark/actions/runs/52658876592/job/162962104905)
records 256/256 complete HMAC/count layout matches, no counterexamples
or indeterminate rows, and 32 excluded boundary rows. The existing native
CLI build at `f3531980000c` selected no malformed or short frames in this
fixture; its `openvpn` filter was unsupported.

A separate check of the logged reference exception selections against
the PCAP payloads identifies a narrower supported structural test. Restrict
to complete opcode-7 datagrams, at least 38 payload bytes, byte 9 nonzero
and at least two nonzero octets among offsets 10–12. When the count at
offset 37 requires an ACK array longer than the reported payload
(`38 + 4 * count > reported`), the reference selects malformed, not short.
Of the 96 complete holdout cases with this prefix, all 24 overruns
are malformed and the remaining 72 are not; comparing all complete
cases with this prefix and minimum length in the four logged matrices
(including complete shorter boundary controls) yields 198 overruns and
94 non-overruns, with no conflicting exception selections. This
does not establish a general OpenVPN layout or verify authentication.

The [4.6.4 array-overrun verification](https://github.com/vchernoy/oxishark/actions/runs/52675036243/job/163015596403)
passed all 192 initially gated complete cases and matched all 98
malformed and 878 short frames of the original edge capture, including
frame 155. The historical 97/98 measurement above is the pre-change result.

In those same logged matrices, the complementary complete opcode-7
cases with at least 38 bytes and without the alternate prefix select
the count at offset 9. All 108 of 402 such cases with an overlong
array (`10 + 4 * count > reported`) select malformed and not short;
all 294 non-overruns select neither. These include 64 plain-layout
overruns in the independent full holdout. No conflicting count,
HMAC-presence or exception selection was observed in that subset.

The initial 4.6-family implementation used only these complete-datagram
array-overrun checks after its existing session-ID boundary, skipping
fragment/segment continuations, captures shorter than 38 bytes and
captured/reported length mismatches. The default 4.6 profile shares
the checks; the evidence is from 4.6.4. Unmeasured later reads, other
opcode classes and other releases remain outside this change. The
4.6.4 oracle gates all 256 full holdout cases (88 malformed, zero
short; 32 short-wire/snapshot controls excluded) and requires frame
155 in the original capture's malformed selection. The Node/Wasm
parity check uses the same synthetic input, compares the exact
complete-case selections to the native 4.6.4 profile, and exercises
memory and spooled scans with summaries both on and off.

The [4.6.4 oracle log](https://github.com/vchernoy/oxishark/actions/runs/52684662926/job/163047153257)
also records the captured/reported boundary controls. Checking the exact
fixture digests, case lengths and exception selections identifies 92
opcode-7 snapshots with at least 9 captured and 38 reported payload
bytes: 13 artificial, 47 control-layout, 16 selector and 16 holdout
cases. All select short except control-layout frames 65, 76 and 87
(counts 10, 60 and 255 at offset 37 respectively, captured 74/reported
76). Among the 54 cases with at least 38 captured bytes, the same
measured layout selector predicts these exceptions: if the array extends
past the capture, the first unavailable four-byte ACK element determines
which length boundary wins. Its end exceeds reported length in those
three cases (78 > 76); earlier cuts of the same payloads observe short
even when the entire declared array exceeds the wire length. The other
51 cases are short. All 38 scoped snapshots with fewer than 38 captured
bytes are short.

The snapshot extension uses this bounded read-order model for the same
4.6-family opcode, excluding fragment/segment continuations. It retains
the complete-datagram check and the initial session-ID check unchanged;
complete short-wire datagrams, snapshots with fewer than 38 reported
bytes after the session ID, other opcodes/releases, and later field
layout interpretation remain unmodelled. The remaining snapshot
classification is an empirical capture-truncation fallback, not a
complete protocol grammar. The 4.6.4 oracle gates the exact 89 short and
three malformed frame selections across the four fixtures, with both
native evaluators. The Node/Wasm gate checks those same exact frame
selections in both storage modes with summaries on and off.

The [subsequent 4.6.4 verification](https://github.com/vchernoy/oxishark/actions/runs/52703476744/job/163108678368)
reports the same fixture digests and complete short-wire controls. In the
48 complete opcode-7 datagrams with 9–37 payload bytes, the reference
selects 18 malformed and zero short; the other 30 select neither. Exact
IDs are pinned in `short_complete_cases()`: ten artificial rows
(19–37 odd), six selector rows (79, 81, 88, 90, 99, 103), two independent
holdout rows (273, 281) and no control-layout rows. The prior native
binary (CI artifact 18221880106, checkout `f209e180cbda`) missed all 18.

The limited complete-wire extension identifies the missing count at nine
payload bytes, the plain count whose four-byte ACK elements would extend
past the reported length at lengths 10–36, and the measured alternate
prefix cuts through 32 payload bytes. All 48 observations fit this
candidate; the original 256 full and 92 snapshot gates are unchanged.
Complete 37-byte controls remain unchanged; alternate-prefix lengths
33–36, short reported snapshots, other opcodes/profiles and later reads
are not inferred from this evidence. No authentication or field layout
claim is made. The 4.6.4 oracle compares exact scoped IDs with both native
evaluators; Node/Wasm checks the same IDs in all four scan modes.


## Display filters (`-Y`, tshark 4.2.2, found by `tools/oracle/filters.py`)

Language and evaluator: `crates/oxishark-filter` (the reference evaluator walks the tree over a fully
dissected frame; `-Y` runs an optimized evaluator that must give the same answers, `--reference` selects the plain one). What expressions mean was fixed by comparing with `tshark -Y` on the corpora.

- **No field, no match, even for `!=`:** `ip.ttl != 64` is false on a frame without `ip.ttl`; `!=` means "the field
  is present and no value equals". For a field with several values (`ip.addr`, repeats in nested ICMP packets) `==`
  is "any equals" and `!=` is "all differ". tshark versions may differ on an absent field, so the oracle's random
  expressions use `!=` only together with a presence check.
- **A field without a value** (`FT_NONE`: `tcp.analysis.retransmission` and the other flags of the TCP analysis, `icmp.no_resp`,
  `tls.resumed`, the `*_element` items of certificates) can only stand alone. With `==`, `!=`, `<`, `in`, `contains` or `matches`
  tshark refuses the filter, "(type=Label) cannot participate in == comparison", with exit status 4, also for `== 0` and on the right
  side of a Boolean field (4.2.2, 4.4.19, 4.6.4 and 4.6.10, #1108). oxishark refuses the same 126 fields; `arp.isgratuitous`,
  `arp.isprobe`, `arp.isannouncement` and `dns.retransmission` are Boolean fields and can be compared.
  `tls.handshake.verify_data` holds bytes from 4.6 on, and comparing them is not supported yet.
- **Slices** (#1397, measured like all the rules on computed values below on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10): `eth.src[0:3]`
  (offset and length), `[1-2]` (first and last), `[:2]`, `[3:]`, `[5]`, and lists of these (`[1-2,5]`). A negative offset counts
  from the end. They work on MAC, IPv4 and IPv6 addresses, texts and byte fields; on a number they are an error, as are a length
  of 0, `[3-1]`, `[1-1]` and `[]`. A part that is not wholly inside the value gives nothing, and the empty rest still
  compares: `eth.src[4:3] != 00` is true. Alone, a slice is true if it is not empty (zero bytes count).
  A text is cut by characters and stays a text; 4.0 cuts it by bytes and gives a byte string. 4.0 also orders byte strings by
  their length first, later releases by the first byte that differs.
- **Functions:** `len()` (bytes of an address or byte field; characters of a text, bytes on 4.0), `count()` (values of a field;
  0 if there is none, but on 4.0 nothing, so every test is false), `upper()` and `lower()` (ASCII letters of a text).
  4.0 and 4.2 take only a plain field as the argument, and a test needs an operator; from 4.4 on arguments can be computed
  (`len(http.host[1:])`) and `len(http.host)` alone means "not 0". From 4.2 on, `upper` or `lower` of a field
  that is not in the frame is an empty list, not a missing value. So a test of every value holds:
  `lower(http.cookie) != "a"` selects frames without a cookie. On 4.0 it does not.
- **Masks:** `ip.src & 255.255.255.0 == 10.0.0.0` and `eth.dst[0] & 1` work on addresses and bytes as on numbers.
  From 4.4 on a mask can be in quotes (`eth.src[0] & "\x02"`), and a word that is not a number and has no colon is a name:
  `& a8` and `& 0a-00` are errors, write `& a8:` or `& 0a:00` (`& 0a`, with a leading 0, still works).
  With a mask on an IPv6 address tshark also selects frames that cannot match: `ipv6.src & ::ff == 2001:db8::1` is never true,
  but of the 276 IPv6 frames of `dns_seed1.pcap` 4.0.17 selects 79, 4.2.2 185, 4.4.19 36 and 4.6.10 275, and other numbers when the
  filter has one more test. oxishark selects none, and the oracle does not generate such masks.
- **Arithmetic:** `+ - * / %` on integers, `+` and `-` on times, a minus in front, and braces to group (parentheses are only
  for whole tests): `ip.ttl + 1 == 65`, `{ip.ttl + 1} * 2 == 130`, `tcp.dstport - tcp.srcport < 0`, `frame.len - ip.len == 14`,
  `frame.time_epoch - 1700000000 > 5`. `*`, `/` and `%` bind tighter than `+` and `-`, those tighter than `&`, and that tighter than
  a comparison. Measured on the same five releases, and compared with random calculations (`calculation` in the oracle):
  - Write blanks around `-` and `/`: they can be part of a word, so `ip.ttl-1` is an unknown name. (4.0 alone reads `18/2` and `ip.ttl/3` as
    divisions. Here they are errors on 4.0 too.)
  - A result can be larger than the field (`ip.ttl + 200 > 255`) and below zero. A literal cannot: it must fit the first field of the
    calculation it is compared with, so `ip.ttl + 1 == 300` is an error, as is `ip.ttl & 1 == 300`.
  - Division rounds towards zero, and `%` has the sign of the left side. A division by zero, or a result that does not fit in 64 bits (32 bits
    on 4.0 and 4.2 unless the field has 64), has no value: `ip.ttl / 0 == 1` is false and `ip.ttl / 0 != 1` is true. From 4.4 on
    a division of two literals by zero is an error.
  - To the right of an unsigned value, a negative one is read as the very large unsigned number with the same bits, in every release:
    `ip.ttl / -2` is 0 and `ip.ttl + -1` has no result. Write `ip.ttl - 1`.
  - Fields with several values give a result for every pair: `tcp.port + tcp.port == 1080` is true for ports 1000 and 80. oxishark
    stops at 4,096 pairs of different values in a frame (64 of each field) and then has no result.
  - A negative number on the right of an unsigned field is compared correctly only from 4.6 on. On 4.2 every such test is true,
    even `ip.ttl == -1`. On 4.0 and 4.4 `ip.ttl > -1` and `ip.ttl == -1` are false, while `!=` and all tests of every value are true.
  - Alone, a calculation is true if the result is not 0: `ip.ttl - 64`. `{ip.ttl}` and `+ip.ttl` alone only ask for the field.
    `contains`, `matches` and `in` do not take a calculation or braces on the left. A set takes calculations as elements from 4.2 on.
  - A calculation of literals only (`2 * 32`) can stand on the right in every release, on the left from 4.4 on. The same goes for one
    that starts with a literal (`1 + ip.ttl == 65`). `100 == ip.ttl + 1` works from 4.2 on.
  - `frame.time`, `frame.time_utc` and `frame.time_epoch` are dates and the other times are durations. From 4.2 on they cannot be compared with each
    other, and on 4.2 neither added nor subtracted ("Dates in a display filter").
  - Three things are not copied. On 4.0 a chain with a calculation in the middle (`ip.ttl < tcp.dstport + 1 < 100`) gives wrong answers. Up to
    4.4 so does a comparison of times more than 68 years apart (`frame.time_epoch + frame.time_epoch > 0` is false). And some calculations
    crash tshark: `ip.ttl / 0` on 4.2.2, and results that do not fit (`ipv6.plen - -1`) on 4.6.4.
- **`max()`, `min()` and `abs()`** (measured on the same five releases, also with random filters, `picked` in the oracle):
  `max(tcp.port) - min(tcp.port) > 1000`, `max(ip.src, ip.dst) == 10.0.0.2`, `abs(ip.ttl - 64) > 5`. `max` and `min` take any number of
  operands and give one value: the largest or smallest of all values of all of them. Fields that are not in the frame do not count, and
  without any value there is no result, so even `max(udp.srcport) != 5` is false on a TCP frame. They take numbers, times, addresses and
  texts; `abs` takes numbers and times, and up to 4.2 flags.
  - Alone they are true if the result is not 0, which 4.0 and 4.2 refuse. `in` does not take them on the left.
  - 4.0 wants all operands to have the same width (`max(ip.ttl, tcp.srcport)` is an error there); later any two integers can be compared.
  - A literal in a function gets its type from the first operand, and on the right of a comparison from the left side:
    `max(ip.ttl, 1000) == tcp.srcport` is an error, `tcp.srcport == max(ip.ttl, 1000)` works. 4.0 always asks the first operand.
  - On the left, 4.0 does not take a literal as the first operand (`max(5, ip.ttl) == 64`), nor a function with a literal at the start of a
    calculation (`max(ip.ttl, 5) + 1 == 65`). Only literals (`max(5, 64) == ip.ttl`) can stand on the left from 4.4 on.
  - Literals in quotes and slices are operands from 4.4 on: `max(http.host, "b")`. Up to 4.2 a text can be a bare word.
  - `max(ip.ttl, -5)` is 64 on every release but 4.4, where it is -5. `min(ip.ttl, -5)` is 64 up to 4.2 and -5 later. (For `abs(ip.ttl) > -1`
    and the like see the arithmetic above.)
  - Up to 4.2 `abs` leaves the sign of a time between -1 and 0 seconds: `abs(tcp.time_delta) < 0` can be true there.
  - Two things are not copied. oxishark does not compare a flag with a number in one function (`max(tcp.flags.syn, ip.ttl)`,
    "not supported yet"). And a calculation or `len()` of a field that is not in the frame, as an operand, crashes tshark 4.2.2.
- **`string()`** gives a number or an address as text, so that `contains`, `matches` and slices work: `string(ip.ttl) matches "4$"`,
  `string(ip.src)[0:2] == "10"`. Numbers are decimal, also of a field that is shown in hexadecimal (`string(tcp.flags) == "24"`). From 4.4 on
  `dec()` does the same, except for signed fields (`ntp.ppoll`), which it and `hex()` refuse, and `hex()` writes hexadecimal with all digits of the field (`hex(ip.ttl) == "0x40"`, `hex(tcp.flags) == "0x0018"`).
  They take a field only, and no text, time, flag or bytes. A missing field counts as with `lower()` above.
- **Functions of addresses** (4.4 and later; 4.0.17 and 4.2.2 say that they do not exist; measured on 4.4.19, 4.6.4 and 4.6.10 with
  `tools/oracle/filter_addresses.py`): `ip_rfc1918(ip.src)` is true for a private IPv4 address, `ip_ula(ipv6.src)` for a unique local IPv6 one,
  `ip_linklocal()` and `ip_multicast()` take both families. They give a flag: alone they ask whether it is true for some value, and `== 0`, `== False`
  and `!= 1` work, but no calculation. Like other functions they do not stand on the left of `in`.
  - `ip_special_name(ip.src) == "Private-Use"` has the name of the block in the IANA registry of special-purpose addresses, and
    `ip_special_mask(ip.src) & 1` its properties: source 16, destination 8, forwardable 4, globally reachable 2, reserved by protocol 1. An address
    outside all blocks has neither, so every comparison with it is false, `!=` too.
  - All blocks are in `crates/oxishark-filter/src/addresses.rs`. Some are not what one may expect: `"This host on this network"` is 0.0.0.0
    alone and has the quotation marks in its name, 192.0.0.0/24, 192.88.99.0/24 and 2001::/23 have no name of their own, and neither do
    the multicast addresses.
- **Floating-point numbers** (#1397; measured on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 with `tools/oracle/filter_numbers.py`):
  `icmp.resptime` and `icmpv6.resptime`, the milliseconds from an echo request to its reply, are doubles. Comparisons, sets, ranges,
  `+ - * /`, `abs()`, `max()`, `min()` and `string()` work with other doubles and with literals (`icmp.resptime / 3 > 21`,
  `icmp.resptime in {0.5 .. 1.5}`), not with fields of another type. There is no `%` and no `&`. `*` and `/` are as exact as a double:
  33.3 is found by `icmp.resptime == 33.3`, but not by `icmp.resptime * 3 == 99.9`.
  - **`float()` and `double()`** (only 4.6) make such a number of an integer, a time, a flag or another double: `double(ip.ttl) / 10 == 6.4`,
    `double(tcp.time_delta) * 1000 > 1.5`, `icmp.resptime < double(ip.ttl)`. `float()` rounds to single precision and the calculation goes on in
    double precision, so `float(icmp.resptime) == 33.3` is false for 33.3. They take a field, a calculation that starts with one and `len()` or
    `count()`, no literal, no `max(ip.ttl, 1)`, and do not stand on the left of `in`.
  - **Literals:** `1.5`, `1e3`, `1.5e-3`, `64` and `0x40` everywhere. `1e+3` is one word from 4.2 on, `0x1p6` (times a power of two) has a
    fraction (`0x1.8`) too. `0b101` is a number from 4.4 on, and a leading zero means octal there (`010` is 8, before 10). A point needs
    digits on both sides (`.5` and `1.` are errors). What does not fit in a double (`1e400`) is an error too.
  - **Infinity:** `inf` and `infinity` in any letter case are numbers in 4.0, 4.2 and 4.6, not in 4.4. In 4.6 they are numbers for a text field as
    well, so `http.host == inf` is an error there without quotes, like `http.host == 1e5` from 4.4 on. A field can be divided by zero, which gives
    infinity; 4.4 and later refuse to divide a constant by zero.
  - **What is no number** (`0 / 0`, the response time 0 divided by 0): up to 4.4 it is equal to every number, and neither greater nor smaller. In 4.6
    it is equal to itself only, and never in order with a number. The literal `nan` is taken by 4.2 and 4.6, where `<` with it is an error on 4.6.
  - **`string()`** writes 17 significant digits up to 4.4 (`33.299999999999997`) and the fewest that give the same number in 4.6 (`33.3`).
  - **Times** take a number without a point from 4.4 on, so `tcp.time_delta > 1e-3` and `frame.time_delta < 0x1` work. The part of a nanosecond is cut
    off, and `12e-1` is 1.199999999 seconds. With a point and an exponent (`1.5e-3`) tshark does not see the exponent and compares with 1.5
    seconds; oxishark reports that this is no time. Up to 4.2 a time has at most nine digits behind the point.
  - Not copied: what tshark does with a time that is infinite or too large (`frame.time_relative > inf` is true for most packets), and the division
    without blanks that 4.0 has (`ip.ttl/2 == 32`).
- **Names of values** (#1449, #918; measured on the same five releases, also with random filters, `named` in the oracle): in a comparison with a
  field whose values have names (`-G values`), a literal that is no number is such a name: `ip.proto == TCP`, `dns.qry.type in {A, AAAA}`,
  `tls.handshake.type == "Client Hello"`. It has to be the whole name, in any letter case. Every release has its own names (`AAAA` came with 4.2).
  - Without quotes a protocol stays a protocol: `ip.proto == tcp` is an error, `ip.proto == TCP` and `ip.proto == "tcp"` are not. oxishark has a
    list of the names that are also protocols or fields of tshark (`ip.proto == pim`). An unknown name is an error, and so is a number in quotes.
  - **A name of several values** (`ip.proto == Unassigned`, `arp.opcode == reserved`) is the first of them up to 4.2. From 4.4 on tshark compares
    the names as texts, so the letter case counts (`== unassigned` finds nothing) and only `==`, `!=` and sets that begin with such a name take
    it; `<` is an error. A set with such a name behind another element crashes 4.4 and later, oxishark refuses it. Names of ranges (`Unassigned` of
    `dns.opt.ext_error.info_code`) work from 4.4 on; before, a field with such a range takes only numbers.
  - **A value without a name** has no text on 4.4: `arp.opcode != reserved` is false for opcode 77 and true in the other releases. On 4.6 its text
    is the number as `-T fields` shows it, so `arp.opcode matches "^77$"` and `eth.type matches "^0x1234$"` find it.
  - `matches` searches the name from 4.4 on and `contains` from 4.6 on (`ip.proto matches "^tcp"`), before that both are errors.
    `vals(ip.proto)` is the name as a text from 4.4 on, for everything that takes a text: `len(vals(ip.proto)) > 4`.
  - On 4.0 a calculation takes the names of its first field (`ip.proto + 1 == TCP`), later none does. A function never does. On the left a name
    needs quotes, except on 4.2, and 4.0 takes none there.
  - **Flags** have texts too: `tcp.flags.syn == Set`, `== "Not set"`, `dns.flags.response == "Message is a query"`, next to `true`, `false` and
    numbers (below). On 4.4 `matches` and `vals()` take a flag but find nothing.
  - tshark registers a few fields more than once, each time with other names: `vlan.priority`, `wlan.fc.type`, `wlan.fc.subtype`, and on 4.0
    `tls.handshake.type`. Up to 4.4 a name in quotes on the right is looked up in the first of these tables, one without quotes or on the left in
    the last one, which `matches` and `vals()` show too: `vlan.priority == "Spare"` is 2, `vlan.priority == Spare` an error. 4.6 takes all tables;
    where they disagree the name that the frame shows is compared as a text. Not copied: on 4.4 `vals(vlan.dei)` shows a name of `vlan.priority`.
- **An operator cannot be a literal:** `http.host == any` is an error, like `in`, `all`, `not`, `eq`, `contains` and the others; write `"any"`. `xor`
  is a plain word on 4.0, `bitand` up to 4.2.
- **The bytes of a frame:** `frame contains "GET"`, `frame matches "get.*http"`, `frame[12:2] == 08:00`, `eth.dst == frame[0:6]` and
  `len(frame)` read the captured bytes of this frame, not a reassembled message, so a frame that the capture cut does not contain
  what was cut off. Measured on the same five releases:
  - `frame contains ""` is false, but `frame[0:3] contains ""` is true.
  - With the whole frame on the left the longer byte string is the greater one in every release: `frame > ff:ff` is true for a frame
    of three bytes or more. For a slice on the left only 4.0 does that.
  - Bytes are written `47:45` or in quotes. A bare number (`frame contains 47`) is one byte up to 4.2 and an error from 4.4 on.
  - The right side can be a literal or `frame`. A slice there needs a slice on the left, except on 4.0. An address or
    another byte field next to the whole frame is an error everywhere: `eth.dst == frame[0:6]` works, `eth.dst == frame` does not.
    On 4.0 an IPv6 address next to bytes gives no stable answer (`ipv6.src == frame[22:16]`), so the oracle does not ask.
  - `&`, `upper()` and `lower()` do not take the whole frame; `frame[0] & 1` works.
- **The bytes of a protocol:** `tcp contains "GET"`, `udp[0:2] == 13:88`, `len(ip) > 20`, `count(ip) == 2`. They work for `eth`, `vlan`, `arp`,
  `ip`, `ipv6`, `icmp`, `icmpv6`, `tcp`, `udp`, `dns`, `mdns`, `llmnr`, `dhcp`, `dhcpv6` and `ntp`; the operators and types are those of the whole frame (above). Measured on the same five releases:
  - **Two lengths.** `contains` and `matches` search everything that the dissector of the protocol was given: its header and what comes behind it,
    up to the end that the protocol below says (`udp contains "x"` finds a text in the payload, `ip contains` nothing in the Ethernet trailer). All
    other operators have the header alone: `udp[8]` does not exist, `len(tcp)` is the length of the header with its options. ICMP and ICMPv6 are
    a header to their end; on 4.4 `tcp` and `arp` are too.
  - The protocols above UDP are the whole payload, with anything behind their message: `len(dns)` is `len(udp.payload)`. Over TCP each DNS message
    counts with the two bytes in front of it that say its length, and one in several segments is whole in the frame that completes it. A message
    in a DHCPv6 relay option is a `dhcpv6` of its own, so `count(dhcpv6) == 2` finds what one relay passed on. `oxishark` goes 32 relays deep, and
    does not look for relay options inside other options.
  - An IPv6 header counts its extension headers (48 with one of 8 bytes), on 4.4 never. A fragment header counts if the datagram is put together;
    from 4.6 on in any case.
  - On the right side of `contains` a protocol is everything it was given too (`arp contains vlan`). On 4.0 a slice there is searched in the header
    alone.
  - **Cut by the capture:** `len()` is what the header says, also if the capture has less of it (`tcp`, `arp` and from 4.6 on `ipv6` count what is
    there). `dns`, `dhcp` and `ntp` are as long as what is there, `dhcpv6` as the datagram says. Two values of the same length are then equal
    whatever their bytes are, so `udp == 13:88:00:35:00:20:00:00` is true for every cut UDP header; a slice gives the ranges that are there completely.
    Only 4.0 takes a slice on the right of a comparison (`udp == udp[0:]`), and compares the bytes of the header with it: none if it is cut.
  - An ICMPv6 message of which not even the type is there counts, with a length of 0. Behind IPv4 it does so only if the frame has room for it.
  - **Broken headers:** `ip` is as long as its second digit says, even 0. Behind anything but an Ethernet type, a version other than 4 makes it one
    byte long, and version 6 is no `ip`. A total length below that of the header does not cut the data. A TCP header length below 20 makes the
    header as long as the segment.
  - In a datagram that is put together from fragments these protocols are those of the datagram, in the frame that completes it.
- **One layer of a protocol:** `ip.src#2 == 10.0.0.1` tests the second IPv4 header of a tunnel, `ip#2` asks whether there is one, and `udp#1[0:2]`
  reads its bytes. The `#` stands directly behind a field or a protocol (a space in front of it is allowed, not behind it). Measured on 4.0.17, 4.2.2, 4.4.19,
  4.6.4 and 4.6.10 (`tools/oracle/filter_layers.py`), the same on all:
  - Every protocol numbers its own layers from 1, in the order of the frame, with the packet that an ICMP error quotes. `#0` and a layer that
    the frame does not have give no value. `frame` has one layer. An extension header is a protocol of its own, so `ipv6.opt.type#1` is that
    of the first hop-by-hop and of the first destination options header.
  - In brackets stand ranges as for bytes, several with commas: `#[2]`, `#[1-2]` (first and last), `#[2:3]` (three from the second on), `#[2:]`, `#[:2]`. But they
    start at 0, where there is nothing (`#[:2]` is the first layer alone), and may go past the last layer.
  - A negative number counts from the last layer **that has the field**: `#[-1]` is the last one. A range between two negative numbers (`#[-2--1]`) has nothing.
  - `oxishark` knows the layers of `eth`, `vlan`, `arp`, `ip`, `ipv6` with its extension headers, `icmp`, `icmpv6`, `tcp`, `udp`, `dhcp`, `dhcpv6`, `ntp` and `frame`. For others, as
    DNS and HTTP (where a layer can have several messages), for the trailer and the padding, and for an extension header without a field (`ipv6.dstopts#2`; `ipv6.dstopts.nxt#2` works) it says that it is not supported.
- **`tcp.payload`** is everything behind the TCP header. It is missing in a segment with RST, and in the one whose FIN ends an HTTP message that was
  waiting for it.
- **Bytes in a filter:** pairs with `:` or `-` between them, a text in quotes, or a character constant. Up to 4.2 a bare word is hexadecimal
  (`eth.src[0] == 10` is 0x10). From 4.4 on a number is one byte of that value (10 is 0x0a, 256 is an error); write `10:`
  for the byte 0x10. A word that is also a protocol name (`ff`, `fc`) is the protocol; write `0xff`.
- **Texts in a filter:** from 4.4 on a bare number (`http.host == 10`) is an error, it needs quotes. `r"..."` keeps
  backslashes: `matches r"^\d+$"`. In a normal string `"\d"` is an unknown escape and an error. `contains ""` is false for a text.
- **A literal on the left and chains:** `80 == tcp.port` and `10 < ip.ttl < 100` work from 4.2 on; 4.0 takes chains of fields
  only. `a < b < c` means `a < b and b < c`.
- **A bare field** (`dns.a`) is true if the frame has it; **a bare boolean sub-field** (`tcp.flags.syn`) exists on every
  TCP frame (`tcp.flags.syn == 1` tests the value); **a bare protocol** (`dns`) is true if the protocol was
  dissected. On 4.2.2, 4.4.19 and 4.6.10, varying captured payload lengths after Ethernet,
  `-Y arp` starts matching at two bytes, `-Y ipv6` at zero. With next header 58,
  `-Y icmpv6` matches a complete 40-byte IPv6 header without any ICMPv6 bytes. This also
  holds behind complete options and routing headers, but not if the last byte of the options
  is a Pad1, which makes the frame malformed first. `-Y http` also matches an HTTP segment that starts no message and a segment inside a
  CONNECT tunnel that shows no `http.*` field (TLS, or data nobody reads): the frames that `-z io,phs` counts as `http`.
- **DNS-like protocol names:** the fields are always `dns.*`, but the bare name depends on the UDP ports: 53 is `dns`,
  5353 `mdns`, 5355 `llmnr`; when a datagram has two known ports the lower one wins. `llmnr` has no
  `dns.flags.recdesired/authoritative/recavail`; `rcode`, `authoritative`, `recavail` exist only in responses
  (top bit of the flags). HTTP over UDP 1900 is `ssdp`, not `http`.
- **`not in`** (also `!in`) is true if the field is there and none of its values is in the set; 4.0 does not ask for the field.
  `all f not in {...}` is true if at least one value is not in the set, but on 4.0 it is the same as `f not in {...}`.
  `all f in {a, b}` is true on 4.0 only if all values equal the same element. The left side of `in` must be a field; an element can also be a field
  (`tcp.srcport in {tcp.dstport}`) or a function of one, but not a slice.
- **Sets** need commas (`{80, 443}`; without a comma it is an error, as in 4.0+); ranges `{60..70}`; `ip.src == 10.0.0.0/8` and
  `ip.src in {a, 10.0.0.0/8}` take subnets, `ip.src == 10.0.0.5/24` compares under the mask.
- **`matches` is case-insensitive** by default (`(?-i)` turns that off, only ASCII letters have a case); `contains` is case-sensitive.
  A pattern sees bytes, in a text too: `.` and `[^a]` take one byte, so `dns.qry.name matches "^..\\.de"` finds `é.de` and `"^.\\.de"` does not. A bare word for a string
  field (`http.request.method == GET`) is accepted. Integers are decimal, `0x40`, `0100` (octal) or
  `0b1000000`. `==` with a literal of another type (`ip.ttl == "64"`, `ip.ttl == 64.0`), an address in quotes
  (`ip.src == "10.0.0.1"`), a number above the field's maximum (`ip.ttl == 256`) and `contains` on an address are errors (exit code 4).
- **Literals for a boolean field** (`http.request`, `tcp.flags.syn`; #857, #1449): `true` and `false` in any
  letter case (4.0: only `True`, `TRUE`, `False` and `FALSE`), a text of the flag (above), or an integer: `0` (also `0x0`, `00`, `0b0`, `+0`) is false, every other value up to 9223372036854775807
  is true (`== 2`, `== 0x10`, `== 100`); a character constant is its code (`'a'` and `'0'` are true, `'\0'` false);
  `-1` is "FT_BOOLEAN cannot be negated.", `1.5`, `1e0` and 9223372036854775808 are "is not a valid boolean". In
  quotes 4.2 and 4.4 read the text case-insensitively as a prefix of `True` (including the empty string) or of `False`
  (`"t"`, `"Tr"`, `""` true; `"f"`, `"fals"` false); `"1"`, `"0"`, `"yes"` and `"trueX"` are `expected "True" or "False", not
  "x"`. 4.0 and 4.6 take only the texts of the flag in quotes, which are `"True"` and `"False"` for one that has no others
  (`http.request == "True"`). `in {1}` and `in {0..1}` work; `http.request != 2` is false on a request (2 means true).
- **`any` and `all` in front of a comparison** (#857): `any f == x` is `f == x`, `any f != x` is `f !== x` (some value
  differs), `all f == x` is `f === x`, `all f != x` is `f != x`; `all f > x` holds if the field is present and every
  value is greater. They also work with `contains`, `matches` and `in`.
  A bare `any f` is "Unexpected end of filter expression".
- **Extension header protocols** (#797): `ipv6.hopopts`, `ipv6.routing`, `ipv6.fraghdr` and `ipv6.dstopts` are true on a
  frame with that header (checked by hand on one frame of each kind built with scapy; the oracle corpus has no
  hopopts, routing or dstopts frames, so the oracle only proves that the filters are accepted).
- **Exit code:** an invalid `-Y` filter exits **4**; tshark checks it before opening the file. `-c N` counts frames read, not
  frames that pass (`-c 1 -Y ip` on a file whose first frame is ARP prints nothing).
- **tshark 4.2.2 crashes:** nested `xor` sometimes kills tshark (SIGSEGV/SIGABRT), so the oracle does not generate it.
  `frame.time_epoch < 4000000000` gives an empty result on 4.2.2 (not checked on other versions) and is not in the oracle.
- **tshark 4.4 and later:** `http.request.uri` is also set on the response frame, the URI of the request it answers, so `-Y http.request.uri` matches responses too ("The URI on a response", #64).
- **Not supported (exit code 2, "not supported yet"):** the bytes of protocols above UDP and TCP other than DNS, DHCP and NTP (`http contains "x"`, `http[0:4]`,
  `count(tls)`) and of other ones, `max()` and `min()` of protocols, the layers of some protocols (`dns.qry.name#1`, see above), raw bytes of a field (`@ip.src`), and `*` and `/` on times (4.4 and later) (#1397). `matches` uses
  our own matcher (a PCRE subset: classes, groups, `|`, `* + ? {n,m}`, lazy quantifiers, `\d \w \s \b`, `(?i)`; no back-references or
  look-ahead); group repetitions give up after about a thousand nested steps instead of overflowing the stack.
- Text values of HTTP and DHCP fields keep their control characters, so `http.host == "a\tb"` finds a tab as in tshark (#1262); each output
  writes them in its own way. A DNS name is different: tshark has the escape in the value itself (a tab in `dns.qry.name` is `\t`, two
  characters, also for a filter), and so has oxishark.

## SSDP and TCP stream numbering (#96)

On UDP port 1900 the HTTP dissector hands an HTTP/2 preface to HTTP/2. The datagram
has no `tcp.stream`, but the next TCP conversation starts at 1 instead of 0
(tshark 4.2.2 and 4.6.10 in #96, also reproduced on 4.4.19). On 4.4.19, sending
the same preface twice on one UDP conversation still reserves only one number.
The first 16 bytes (`PRI * HTTP/2.0\r\n`) suffice. The first 15 do not.
See `ssdp_http2_reserves_one_stream_per_udp_conversation` in `tests/flows.rs`.

## Transport service labels in selected fields

`tshark -r docs/samples/dns_basic.pcap -Nt -Tfields -eudp -eudp.dstport -c1`
prints `55555 (55555)` and `domain (53)` in the UDP label followed by a
numeric port column on 4.2.2, 4.2.6, 4.4.19 and 4.6.10. With
`corpus/synthetic/tcp_http.pcap` and TCP selectors the labels include
`safetynetp (40000)` and `http (80)`. On 4.0.17 all four labels repeat
the numeric port. A final `-n` removes the parenthesized numbers.
See `tools/oracle/service_names.py`.

## JSON and EK with selected fields (#77)

With `TZ=UTC tshark -r corpus/synthetic/tcp_http.pcap -c1 -T json -e ip.src -e frame.number -e ip.src`,
4.2.2, 4.4.19 and 4.6.10 show one array per present field in last-selector order
(`frame.number`, then `ip.src`). EK changes dots to underscores and writes the
timestamp in milliseconds as a string. The first two releases include `"_type":"doc"`
in the index metadata, while 4.6.10 omits it. With explicit selectors, `-j tcp` and
`-J tcp` still show the selected IP address.

With the ICMP error in `tools/oracle/json_output.py` (`repeated()`),
`-e ip.src -e frame.number -e ip.src -e udp.dstport` produces one IP array
containing both 192.0.2.1 and 192.0.2.2. The first and last occurrence
modes select one value each, still inside an array. On a frame without
IP the key is absent. Adding `--no-duplicate-keys` to JSON does not change
the bytes. The oracle checks all three modes with and without the switch
and checks the corresponding EK arrays separately.

Run `tshark -r corpus/synthetic/edge_seed100.pcap -o tcp.desegment_tcp_streams:FALSE
-o tcp.analyze_sequence_numbers:FALSE -T ek -e http.request.uri -e http.request.version
-Y 'frame.number == 767 || frame.number == 768 || frame.number == 769 || frame.number == 1113'`.
A payload ending at `GET` or `GET ` has an empty URI and no version.
For `GET /`, the version exists and is empty. Replacing the host in the synthetic
HTTP request with an embedded tab yields a JSON tab escape, distinct from a literal
backslash followed by t. The oracle tests this.

## Raw frame JSON (#77)

Adding a single 0x8100 or 0x9100 tag to the first ARP request or DNS
query in the synthetic corpus produces `vlan_raw` at byte 14 with length
4 in `-T jsonraw -j frame`. A 0x88a8 tag produces `ieee8021ad_raw` there.
With 0x88a8 followed by 0x8100 the VLAN layer starts at 18 and ARP or
IPv4 at 22. See `tools/oracle/raw_json.py` for the packet construction.

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, two 0x8100 tags with
TCIs 100 and 101 on the ARP request give two `vlan_raw` keys with hex
strings `00648100` and `00650806` at offsets 14 and 18. Each is followed
by a `vlan` placeholder. With `--no-duplicate-keys`, `vlan_raw` is one
array of spans in wire order, then `vlan` is an array of placeholders.
A single tag retains the original shape. Mixed 0x8100/0x9100 stacks and
a pair of customer tags after a 0x88a8 service tag follow the same rule.

With `-T jsonraw -j frame`, protocol bytes and offsets remain visible
even for layers represented by a filtered placeholder. On 4.0.17,
4.2.2, 4.2.6 and 4.4.19 the raw array has five elements. The 4.6.10
binary appends zero and omits the first time delta and the first
displayed delta independently. Selecting frame 2 alone in dns_basic.pcap
shows only the former. In 4.0.17 the epoch field has type 25 and follows
offset_shift, and time_utc is absent. See tools/oracle/raw_json.py.

For pcapng Enhanced Packet Blocks and obsolete Packet Blocks without
packet options, `-T jsonraw -j frame` inserts `frame.section_number_raw`
and `frame.interface_id_raw` before the encapsulation. Both use the
same synthetic type 7 tuple as the frame number. The following
`frame.interface_id_tree` contains only `"filtered": "frame.interface_id"`,
even for a named interface. Checked with 4.0.17, 4.2.2, 4.2.6, 4.4.19 and
4.6.10 using `tools/oracle/raw_json.py`, including opposite-endian sections,
two timestamp resolutions and a filter skipping the first packet.

On the same five releases, Enhanced Packet Block options in either byte
order yield these additional fields with `-T jsonraw -j frame` (see
`packet_options` in the same script). One or more comments produce a single
empty `pkt_comment_raw` span with a filtered `pkt_comment` before the frame.
The queue, flags (with a filtered subtree) and packet ID precede the
encapsulation in that order, independent of option order. The drop count
follows the captured length. Direction values 1 and 2 in the low two
bits add `frame.p2p_dir_raw` after `frame.ignored_raw`, while 0 and 3 do
not. The same rule holds for all eight reception types combined with
each of bits 24–31 separately or together. FCS lengths are outside this
layout. With the DNS fixture in `packet_options` and flags 0x20, TShark
4.6.10 shortens the DNS span and emits a malformed layer.

Ethernet snoop v2 uses the classic pcap frame layout for these DNS
records. A pcapng Simple Packet Block keeps section and interface metadata
but has no time fields. In UTC the index date is 1970-01-01. On 4.6.10
a timed frame immediately after an untimed one lacks `frame.time_delta_raw`.
Its `frame.time_delta_displayed_raw` instead follows the previous displayed
frame. For timed, timed, untimed, timed, timed records with
`-Y "frame.number != 3"`, frame 4 therefore has only the displayed delta.
With `-Y "frame.number == 3 || frame.number == 5"`, frame 5 has only
the capture delta. On 4.0.17, 4.2.2, 4.2.6 and 4.4.19, timed frames
always include both delta fields.

For UDP DNS queries, `-T jsonraw -j frame` labels both the raw layer and
its filtered placeholder according to the lowest registered DNS-family port.
Port 53 selects dns, 5353 mdns and 5355 llmnr in either direction. Two
unregistered ports can still yield dns by heuristic detection. Reproduce
with the 16 port pairs in `tools/oracle/raw_json.py`.

On the first query in `corpus/synthetic/dns_basic.pcap`, try
`-nr corpus/synthetic/dns_basic.pcap -c1 -Tjsonraw -j frame` with
`-d udp.port==53,mdns` or `-d udp.port==53,data`. The UDP payload
appears as `mdns_raw` or `data_raw` despite the usual DNS port.
With `-d udp.port==53,ntp` the short NTP span is followed by an
empty `_ws.malformed_raw` marker.

## IP tunnels (#80)

`python3 tools/oracle/tunnels.py` generates IPv4 and IPv6 packets encapsulated
with protocol 4 or 41, and GRE version 0 carrying either IP family. It compares
`-T fields` on every captured prefix starting at the Ethernet header boundary,
including GRE with the checksum, key and sequence number flags. The 2,228 rows
match on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10. GRE routing, GREv1 and
non-IP GRE payloads are outside this decoder.

On 4.4 and 4.6, consecutive IP headers start separate layers for `ip.src#2`
or `ipv6.src#2`. The generated IPv6 `ip.version` is part of the IPv6 layer.
For IPv4 inside IPv6, `-e ip.version` prints `6,4`, while `-e ip.version#1`
prints `4,6`. The two families count their layers independently.

## Ethernet bridge taps (#181)

The synthetic GRE type 0x6558 and UDP/4789 cases in tools/oracle/bridges.py
contribute an additional Ethernet address pair when 14 inner header bytes
are available. A keyed GRE header moves that boundary by four bytes.
Both Ethernet pairs count the full original frame length. With VXLAN
the inner header starts eight bytes into the UDP payload. Both directions
of port 4789 worked on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10. Port
8472 contributed the additional pair only on the latter two releases.
Port 4790 did not match this layout. This implementation stops after
the bridged Ethernet header and does not decode its payload.

## Linux cooked link headers

Run `tshark -r corpus/synthetic/sll2.pcap -T fields -e frame.cap_len -e sll.pkttype -e sll.hatype -e sll.ifindex -e sll.etype -e sll.halen -e sll.src.eth`.
The last 21 frames contain every prefix of the 20-byte SLL2 header. At 11 bytes
4.6.10 prints packet type 4, hardware type 1, interface 61 and type 0x0800.
Versions 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.4 (CI run 50666584437, frame 24) wait for byte 12. The precise transition between 4.6.4 and 4.6.10 is unverified. At 12 bytes all
five also print the address length. The MAC appears at 18 bytes. On the older
16-byte SLL header (`sll.pcap`), packet and hardware types appear together at
4 bytes, address length at 6, the MAC at 12 and the protocol at 16.

A four-byte address is `sll.src.ipv4`, a six-byte address is `sll.src.eth`.
Protocol 0x0600 still appears as `sll.ltype`, 0x0601 as `sll.etype`.

The [4.2.2 observations for #726](https://github.com/vchernoy/oxishark/issues/726#issuecomment-8100085011)
report frame 10 as the only `_ws.malformed` match in both cooked fixtures. Its protocol is
0x0004 (802.2), but the frame ends at the cooked header, before any LLC bytes.
The [reported short counts](https://github.com/vchernoy/oxishark/issues/726) are 17 and 21.
To check the selections, run `tshark -n -r corpus/synthetic/sll.pcap -Y _ws.malformed -T fields -e frame.number`
and repeat with `_ws.short` and `sll2.pcap`. The filter oracle checks both complete frame lists.
The cooked LLC check covers the minimum three-byte header only.

These tests cover IP and ARP payloads. Other address bytes, padding, trailers
and special hardware encapsulations are outside the supported field set.

## BSD null, loopback and PPP

On `corpus/synthetic/null.pcap`, compare `-T fields -e null.family -e null.type -e ip.src -e ipv6.src`
with the same flags on `loop.pcap`. Both use a four-byte header. For link type 108
the family is big-endian, even for unknown families. For type 0, tshark recognizes
both byte orders. Family 2 carries IPv4 and 24, 28 and 30 carry IPv6. The value
1500 appears as a family, while 1501 appears as `null.type` 0x05dd for type 0.
A header cut before the fourth byte yields no family or type.

On `corpus/synthetic/ppp.pcap`, use `-T fields -e ppp.address -e ppp.control -e ppp.protocol`.
The first eight frames exercise IPv4 and IPv6 with all combinations of address/control
and protocol field compression (RFC 1661). The 0xff address appears on its own at
one captured byte. The protocol appears only once the entire one- or two-byte field
is available. Observed on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10.

## Radiotap and IEEE 802.11

For the prefix sweep in `corpus/synthetic/radiotap.pcap`, compare
`-T fields -e frame.cap_len -e radiotap.version -e radiotap.length -e wlan.fc.type -e wlan.ra -e wlan.ta -e wlan.bssid`.
The radiotap version and length appear at four bytes. With an eight-byte radiotap
header, the frame type appears at ten bytes, receiver at 18 and transmitter
and BSSID at 32 on a normal data frame. The first ten packets exercise all
four distribution system directions, QoS data and protected frames. The
four-address case has no BSSID. An ACK has a receiver only, an RTS also
has a transmitter. The declared length locates the 802.11 frame.

The supported subset includes unprotected data with a zero-OUI SNAP header.
It does not decode management bodies, aggregated frames or protected payloads.
Compared with tshark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10.

The [TShark 4.2.2 counts in #726](https://github.com/vchernoy/oxishark/issues/726)
are five matches for `_ws.malformed` and 33 for `_ws.short` in this capture.
Run `tshark -nr corpus/synthetic/radiotap.pcap -Y _ws.malformed -T fields -e frame.number`
and repeat with `_ws.short` to compare frame numbers. The [Radiotap format](https://radiotap.org/)
includes the first four-byte presence word in the header length. Frames 48–50 declare
0, 4 and 7 bytes, all below the eight-byte minimum. Frame 51 declares 255 bytes
with only eight on the wire. Frames 15–47 are capture cuts of a longer packet.

## Capture output (#47)

In classic pcap the low 16 bits identify the link type. Bit 26 signals a
declared FCS length in 16-bit words in the high nibble. See the
[pcap header specification](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-06.html#section-4).
For a network word of `0x24000001`, TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and
4.6.10 rewrite the classic network word as 1 and produce an Ethernet pcapng
interface without an FCS option. The CLI follows that conversion. Use
`CaptureReader::pcap_fcs_length` before conversion to retain the declaration.
The record bytes themselves are unchanged. See `tools/oracle/save.py`.

On Linux with `web/examples/varied.pcap`, `-Y udp -w - -F pcap` keeps
the original link type and snapshot length and writes little-endian
records. With `-F nsecpcap` the fractional seconds use nanoseconds.
An empty selection still produces a header. With tshark 4.6.10 the
default pcapng output includes the producer version in its section
header. The interface block omits if_tsresol for microsecond input
and sets it to 9 for nanosecond input. Enhanced packet blocks store the
high timestamp word first. OxiShark omits the producer option.

On 4.6.10, repeated `--capture-comment` arguments produce ordered option
code 1 records in the section header. Each length counts UTF-8 bytes
before padding to four bytes. An empty comment adds no option. A comment
without `-w` or with classic pcap output returns exit code 1.

For pcapng input on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10,
`-r - --capture-comment one --capture-comment é -w -` keeps an existing
section comment before both additions. TShark on x86-64 writes a
little-endian output section even for big-endian input. OxiShark keeps
the input byte order so that interfaces and packet blocks can be copied
verbatim. Compare decoded section comments in `tools/oracle/save.py`.

## Report discovery (#54)

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, `-G help` and `-G '?'`
list reports in the same order. The list includes `dissectors` and `services` starting
with 4.2.2. OxiShark describes only the reports it supports.
An empty argument or uppercase HELP exits 1. The attached forms
`-Ghelp`, `-Gfields`, `-Gprotocols`, `-Gftypes`, `-Gvalues`, `-Gdecodes`,
`-Gdissector-tables` and `-Gheuristic-decodes` work on 4.6.10. Earlier
releases print `-G only valid as first option` and exit 1. With no
argument, `-G` generates the fields glossary through 4.4.19, which
warns about deprecation. On 4.6.10 it prints usage on stdout, reports
the missing argument on stderr and exits 1.

## Field and protocol reports (#54)

For `-G column-formats`, 4.0.17 prints 50 rows starting with a percent
sign. 4.2.2, 4.2.6 and 4.4.19 omit `%q`, `%V`, `%y` and `%E`. On 4.6.10
the extra `%md` row means Number displayed. In that release the second
column is padded to at least 35 characters and each row ends with a
third column, sometimes empty. For example, `%Yut` has the abbreviation
`_ws.col.utc_ymc_time`. The comparison in `tools/oracle/reports.py`
checks each format row verbatim. OxiShark omits the explanatory text
and preference examples that follow the table.

`-G plugins` reports installed extensions with version, type and path.
Rows depend on local installation. The tests check the exit status of
both command spellings and require an empty list for OxiShark.

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, `-G fieldcount` includes
protocols in the total and lists duplicate names, deregistrations,
preallocation and storage separately. For example, the 4.6.10 binary
here reports 290210 entries, of which 3170 are protocols. Counts and
memory depend on the implementation. OxiShark counts the active `P`
and `F` rows of its own `-G fields` output. The static glossary has no
duplicate active keys, deregistrations or preallocated pointer array.
Its storage line measures the embedded `fields.txt` in whole KiB.
`tools/oracle/reports.py` compares the layout and checks the protocol
count against each program's own `-G protocols`.

`-G fields` interleaves protocol rows with field rows. Empty descriptions still
have a preceding tab. At 08f6e0f, four of the 176 OxiShark output selectors
(`frame`, `null`, `ppp`, `sll`) appear only as protocol rows (`P`) on all
five releases. Count distinct field rows (`F`, by abbreviation) across
all installed protocols for the percentages below.

| TShark | Shared | Registered | Coverage |
| --- | ---: | ---: | ---: |
| 4.0.17 | 170 | 212439 | 0.080% |
| 4.2.2 | 170 | 248574 | 0.068% |
| 4.2.6 | 170 | 248598 | 0.068% |
| 4.4.19 | 171 | 258514 | 0.066% |
| 4.6.10 | 172 | 269527 | 0.064% |

`tcp.analysis.partial_ack` appears from 4.4 and `tcp.analysis.ambiguous_ack`
from 4.6 in this sample. `-G protocols` prints three columns in 4.0.17
and six on the other four releases.

On 4.4.19 and 4.6.10, `tshark -G fields,frame.number` prints the name,
a tab and `Frame Number`. The prefix is case sensitive. `fields,ntp`
includes the protocol and `fields,ntp.` omits it. An empty prefix lists
all names in glossary order. A missing prefix such as `IP.SRC` produces
no rows and exits 1. The 4.0.17, 4.2.2 and 4.2.6 binaries reject even
`fields,` with exit 1. Only 4.6.10 accepted the attached form
`-Gfields,frame.number` in these tests.

With `-G fields` on all five releases, the mDNS and LLMNR protocol
rows follow DNS in that order, before its fields. SSDP follows HTTP
before the HTTP fields. In `-G protocols`, LLMNR precedes mDNS instead.
`-G dissectors` on 4.2 through 4.6 lists `llmnr` and `mdns` with their
own short names. There is no separate registration for SSDP in this
report. The CLI includes protocols known to the filter vocabulary even
when they share all selected fields with a different parent. The
metadata in `fields.txt` and `protocols.tsv` comes from these binary reports.
Run `python3 tools/oracle/reports.py` after a release build to compare supported
rows in order and write four files under `target/oracle/`:

- `registry.tsv` groups distinct field names by the parent reported by
  TShark, including protocols with zero supported fields. For example,
  4.6.10 gives 18/138 for `ip`. A shared name counts once per parent
  and only once globally.
- `missing-fields.txt` lists reference names missing from OxiShark output.
- `protocol-selectors.txt` lists output selectors registered only as protocols.
- `unregistered-fields.txt` lists output selectors absent from both kinds of
  row in this release.

These figures measure registry breadth. Coverage of fields present in actual
captures is [measured separately](tshark-versions.md#compatibility-counts).

### Elasticsearch mapping (#54)

With `-G elastic-mapping --elastic-mapping-filter udp,ospf`, all five
profiles use `mappings.properties.layers.properties`. UDP port fields
map to integer and OSPF area IDs to ip. The 4.0, 4.2 and 4.4 reports
set dynamic to false. The 4.6 report instead includes a top-level
index_patterns array containing `packets-*`. It uses date_nanos and
double for absolute and relative times, byte for signed eight-bit
fields and the literal string `unsigned long` for unsigned 64-bit
fields. Earlier releases give date for both time types, short for
signed bytes and long for unsigned 64-bit fields. Only 4.6 accepts the
filter before `-G`. Protocol keys are case-sensitive and a space after
a comma is significant. Unrecognized keys select nothing.

The projection skips text, hardware addresses and untyped flags.
The WLAN type and subtype map to integer despite their FT_UINT8
glossary type. In 4.6.10 the command with `--elastic-mapping-filter frame,ah`
can emit multiple frame objects. The comparison in
`tools/oracle/reports.py` combines properties from repeated groups
before comparing the supported subset as JSON. Selected-field
`-T ek -e udp.srcport` places `udp_srcport` directly under layers.

### Dispatch reports (#54)

`tshark -G dissectors` prints the registered name and the short protocol
name separated by a tab. Selecting the 19 short names in OxiShark's
`-G protocols` gives 35 rows on 4.2.2, 4.2.6 and 4.4.19. On 4.6.10
there are 36 rows because both `ip` and `ipv4` map to IPv4. The
4.0.17 binary rejects this report. Only 4.6.10 in this matrix accepts
`-Gdissectors` as one argument. See `tools/oracle/reports.py` and the
observed registrations in `dissectors.txt`.

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 the eight selected rows of
`tshark -G dissector-tables` match byte for byte across releases.
`tshark -G decodes` uses decimal selectors through 4.4.19 and zero-padded
hex for Ethertype, GRE and PPP in 4.6.10. UDP 8472 maps to VXLAN on the
last two releases. The 4.0 and 4.2 binaries list bindings in a different
order. OxiShark sorts by table name and numeric selector. The oracle
applies this ordering to the selected reference rows and compares every
byte of each row. On 4.6.10 the selection covers 8 of 678 tables and
40 of 13503 bindings. Counts depend on the installed reference profiles.
These are reference registrations. They do not imply complete dissection
or configurable dispatch in OxiShark.

The five releases list TCP 1900 as http and 5353 as dns. UDP 1900,
5353 and 5355 map to ssdp, mdns and llmnr respectively. For these
and the other selected port bindings, `tshark -G services` has one
row per transport and port, sorted by port with TCP before UDP.
On 4.2.2 and 4.2.6 this selects 12 rows. On 4.4.19 and 4.6.10 it
selects 13, including otv for UDP 8472. The 4.0.17 package rejects
this report. Only 4.6.10 in this matrix accepts `-Gservices`.
See `services` in `tools/oracle/reports.py`.

For `tshark -G heuristic-decodes`, selecting rows whose second column
is one of the registered output protocols yields six rows on 4.0.17,
4.2.2, 4.2.6 and 4.4.19. On 4.6.10 three more rows register IPv6 over
DECT NR+ and IPv4 and Ethernet over GTP. The 4.0.17 report has three
columns. The other releases have six, including a short name and a
description. PPP over USB bulk is disabled in all five profiles. The
relative order of USB and UDP varies by release. OxiShark and the oracle
sort complete rows bytewise, preserving duplicates and flags.

### Numeric host fields (#52)

On `corpus/synthetic/dns_basic.pcap`, running
`-n -T fields -e ip.src_host -e ip.host -e eth.addr_resolved` yields
`10.0.0.5`, `10.0.0.5,10.0.0.1` and
`aa:bb:cc:00:00:02,aa:bb:cc:00:00:01` on the first packet.
On `rawip_229.pcap`, `-n -T fields -e ipv6.host` yields
`2001:db8::1,2001:db8::2`. The CLI comparison checks both individual
and paired numeric host fields without enabling external resolution.

### Endpoint aliases (#123)

Running `-n -r corpus/synthetic/dns_basic.pcap -T fields -e eth.addr -e ip.addr -e udp.port`
shows destination then source for Ethernet and source then destination for
IPv4 and UDP. The first packet has `10.0.0.5,10.0.0.1` and `53124,53`.
The flags comparison includes IPv6 and TCP pairs and captures with
more than one header of the same protocol.

### Individual IP and TCP flags (#123)

With `-nr corpus/synthetic/tcp_http.pcap -c1 -Tfields -etcp.flags.syn -etcp.flags.fin`
4.0.17 prints 1 and 0. On 4.2.2, 4.2.6, 4.4.19 and 4.6.10 the same
fields are True and False. Selected-field JSON and EK retain the spelling as
strings. The flags comparison covers all three IPv4 flags and eight TCP flags.

### VXLAN, NTP and SSDP switches (#48)

On TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10,
`--disable-protocol vxlan` skips both registered and explicitly bound
VXLAN ports. A UDP 4789 to 5353 packet then reaches mDNS, and an unclaimed
DNS query from port 4789 can be recognized by content. With
`-d udp.port==53,vxlan` the disabled binding still replaces DNS on that
port. If both switches are given, 4.0 disables VXLAN and later versions
enable it in either order. Reproduce with `switches` in
`tools/oracle/decode_as.py`.

With `--disable-protocol ntp`, UDP port 123 no longer supplies
`ntp.flags`. A datagram from 123 to 5353 can then reach mDNS.
A disabled binding such as `-d udp.port==60001,ntp` does not force
NTP. Conversely, `-d udp.port==123,dns` still selects DNS.
The same switch hides the NTP fields on individual TCP segments
to and from port 123. See `ntp_switches` in `tools/oracle/decode_as.py`
for IPv4, IPv6, mixed switches and both orders of the two NTP options.

With `--disable-protocol ssdp`, an M-SEARCH request from UDP port 1900
to 60000 loses both the SSDP label and `http.request.method`. Sending
it to 5353 instead shows `dns.id` 0x4d2d, the first two bytes of M-SEARCH.
Explicit SSDP assignments also obey the switch. With both disable and
enable, 4.0 disables SSDP and later versions enable it in either order.
See `ssdp_switches` in `tools/oracle/decode_as.py`.

With `--disable-protocol mdns`, the first query from dns_loopback.pcap
sent from UDP 5353 to 5355 matches `llmnr`. Sent to 61000 it matches
`dns` through payload detection. Neither matches `mdns`. The same
switch disables explicit mDNS assignments. With both switches, 4.0
disables mDNS and later profiles enable it in either order.

With `--disable-protocol llmnr`, the same query from UDP 5355 to 61000
matches `dns` and from 5355 to 5353 matches `mdns`. An explicit
`-d udp.port==60000,llmnr` selects `llmnr` even from 60000 to 5353.
The switch precedence is the same as for mDNS. See
`multicast_switches` in `tools/oracle/decode_as.py`.

With `-d udp.port==60000-60001,dhcp`, the Discover in
`tools/oracle/dhcp.py` shows `dhcp.id` 0x01223344 on either endpoint
in that range. A later `-d udp.port==60000,data` leaves 60001 bound
to DHCP. Disabling DHCP suppresses the fixed header fields both on
the range and on 67 and 68. When both switches are present, 4.0.17
disables DHCP and 4.2.2 through 4.6.10 enable it in either order.

### Protocol lists (#48)

With the same query sent between ports 53, 5353, 5355, 60000 and
61000, `--disable-protocol=mdns,llmnr` gives the same selections
as two separate switches on 4.2.2, 4.2.6, 4.4.19 and 4.6.10.
Adding `--enable-protocol=mdns` restores mDNS alone. On 4.0.17
the comma-separated option leaves both protocols enabled, while
two separate switches disable them. See `protocol_lists` in
`tools/oracle/decode_as.py`.

### UDP DNS heuristic (#48)

With the first query from dns_loopback.pcap on UDP 60000 to 61000,
`--disable-heuristic dns_udp` changes the last layer from dns to data.
Changing the destination to 53 or specifying `-d udp.port==60000,dns`
restores DNS. On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, disabling
wins over `--enable-heuristic=dns_udp` in both orders. See
`dns_heuristic` in `tools/oracle/decode_as.py` for combinations with
mDNS and LLMNR controls.

### UDP Decode As (#48)

With `-d udp.port==60000,vxlan`, an eight-byte VXLAN header followed by an
Ethernet frame gives a second `eth.src`, `eth.dst` and `eth.type` starting
at 22 payload bytes. With 21 bytes only the outer values appear. This
holds for both short IPv6 datagrams and truncated IPv4 captures on
4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10. The override wins even when
the other port is 53. See `vxlan()` in `tools/oracle/decode_as.py` for
both directions, ranges and overlapping rules.

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, use `-d udp.port==42000,ssdp`
on the datagrams in `tools/oracle/ssdp.py`. An M-SEARCH request matches
`-Y ssdp` and exposes `http.request.method` and `http.host` but does
not match `-Y http`. Twenty zero bytes in the same direction match
`ssdp` after that request and fail to match before it. The test also
compares explicit ranges and later data overrides on one port.

With `-d udp.port==60000,dns`, TShark selects ordinary DNS for both directions
before consulting the static port bindings. For example, a query from 5353
to 60000 now matches `-Y dns` and stops matching `-Y mdns`. The UDP fields
retain the original ports. Run `python3 tools/oracle/decode_as.py` after a
release build to compare the first query from the loopback fixture under
24 port combinations. Rules for ports 67, 5353 and 60000 are each tested
without filtering, with `dns` and with `mdns or llmnr`.

On the same 24 port pairs, `udp.port==60000-61000,dns` matches 14
frames with `-Y dns`, as does `udp.port==60000:1001,dns`. The shorter
`60000:1000` selector leaves out port 61000 and gives 10 frames.
Repeated `-d` bindings to DNS at 60000 and 67 give 17. The oracle
also covers a range overlapping a single selector. With `-T json` and
`-T ek` the same filters retain the same packets. The oracle compares
the complete selected-field output, including DNS IDs and query names.

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, explicit UDP bindings
on both endpoints select the lower port. With `-d udp.port==60000,ntp`
and `-d udp.port==61000,dns`, the loopback query between those ports
in either direction yields `ntp.flags` = `0xbe` in either rule order.
When two rules set the same port, the later rule wins. With DNS assigned
last on 60000 the same bytes yield `dns.id` = `0xbeef`.

On those five releases, `-d udp.port==60000,mdns` selects `mdns`
instead of `dns` even opposite port 53. Fields retain the `dns.`
prefix. A synthetic A answer on 61000 to 60000 with class 0x8001
and address 1.2.3.4 still gives `dns.a` = `1.2.3.4`, just like class
1. The mDNS cache-flush bit is independent of port 5353 in this case.
On 4.0.17 both this rule and `-d udp.port==60000,dns` give
`1.2.3.4` for every tested class (0, 1, 2, 3, 4, 255, 0x8000,
0x8001, 0x8002, 0xc001 and 0xffff). From 4.2, plain DNS gives
the address only for class 1 in this sweep (#385).

On the same five releases, `-d udp.port==53,data` on
`corpus/synthetic/dns_basic.pcap` leaves the source ports 53124 and 53
visible. Both `dns.id` cells are empty and `-Y dns` returns no frames.
A subsequent DNS binding for port 53 restores both IDs. On the 25
port pairs from `tools/oracle/decode_as.py`, explicit data bindings
also suppress automatic NTP and mDNS selection. The same range and
precedence rules apply to all three choices.

### SNMP before VXLAN (#1416)

An SNMP request from client port 4789 to port 161 is SNMP, and there is no inner
Ethernet header: the lower port is asked first. The same ports with a VXLAN
payload give a second `eth.src` and `eth.dst`, so port 161 lets go of a
datagram that does not look like SNMP. Ports 161, 162 and 8161 do this in both
directions, and 4789 to 8161 is VXLAN whatever the payload is, because 4789 is
lower. Found by sending one SNMP message to each of the 65,535 ports.

What looks like SNMP on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10:

- the first tag is a SEQUENCE (0x30, also 0x10) and the next one an INTEGER (0x02, also 0x22);
  their other bytes can have any value;
- the length of the SEQUENCE fits in the datagram; bytes behind it are `data`; of a long form
  only the low 32 bits count (`85 01 00 00 00 05` is 5);
- a datagram or capture that ends before the second tag is SNMP too (malformed or short). One that
  ends in a first tag of several bytes (`3f 81`) is `data`, unless the number read so far is 16
  (`3f 90`); if only the capture ends there it is short, whatever the class of the tag. Found with
  every datagram of one and two bytes.

The flags of a VXLAN header are not looked at: with each of the 256 values of
the first byte, 40000 to 4789 is VXLAN. RFC 7348 asks for the flag I (0x08).

tshark also remembers who spoke SNMP: in a capture where 4789 to 161 came first,
a later SNMP message from 4789 to 9999 is SNMP as well. OxiShark shows VXLAN
there. See `snmp_or_vxlan` in `tools/oracle/decode_as.py`.

### Field types (#54)

Filtering `tshark -G values` by column two for the declared output fields
produced 1304 rows on 4.0.17, 1311 on both 4.2.2 and 4.2.6, 1320 on
4.4.19 and 1354 on 4.6.10. Only the last of these included `icmp.type`.
The comparison in `tools/oracle/reports.py` includes the E rows, duplicate
values, ordering and trailing spaces. The table in `values.txt` uses
`\s` for a final space in the PPP entry for 79.

Running `tshark -G ftypes` on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10
printed the same 46 identifiers in order. Character and integer widths
use bytes in 4.0.17 and bits thereafter. Only the two tested 4.2 releases
omit the space before `bits` in FT_UINT64 and FT_INT8. The listing is
reference metadata and includes types absent from the selected fields.

## Selected time fields (#59)

With TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, run
`tools/oracle/time_fields.py` against the corresponding binary. At
4.1, 5.5 and 3.8 seconds with frame 1 filtered out, frame 2 has
`frame.time_relative` and `frame.time_delta` of `1.400000000`.
The next delta is `-1.700000000`. The first displayed frame lacks a
previous displayed time. For that delta 4.6.10 omits the field and
earlier releases print `0.000000000`. The same rule applies to the
first captured delta. Selected times keep nine digits with `-t r`,
`-t dd` or `-u hms`.

A pcapng Simple Packet Block has none of these fields, no
`frame.time_epoch` either, and interrupts the corresponding
previous-time sequence. On 4.0.17 it counts as
epoch zero for later subtraction, including as the initial reference
if it comes first. Later releases start relative time at the first
timed frame and treat a missing previous time like the first delta.

In the statistics (#1334; `statistics()` in `tools/oracle/time_fields.py`,
4.2.2, 4.4.19, 4.6.4 and 4.6.10; 4.0 not looked at) such a frame counts at the
time of the first frame. In `io,stat` this is the current interval, because the
interval of a column never moves back. 4.4 takes it as a frame of 1970: its
conversations start at `-1700000000.25` and last as long. If the first frame of
the file has no time, 4.4 and later count every frame at the start: all
durations of `conv` are `0.0000` and `io,stat` has everything in the first
interval, though it prints the whole duration. 4.2.2 then starts at the first
frame that has a time.

Response times are not moved. `icmp.resptime` and `-z icmp,srt` subtract the
times in the file, and a missing one is 0, which gives `1700000000350` ms
(`response_times()`, the same releases). The table leaves the minimum at `0.000`
in frame 0 if every time is 4294967295 ms or more. 4.6 prints the field with the
fewest digits, and with an exponent when it has six zeros or more behind them:
`1e+06`, `1.1e+07`, but `1100000`.

On the six timed frames of the classic sample, filtering by
`frame.number == 1 || frame.time_delta_displayed > 0` displays frames
1 and 2. Frame 5 at 5 seconds is still compared with frame 2 at
5.5 seconds even though frame 4 was at 2.9 seconds. Filtering only
by `frame.time_delta_displayed == 0` displays frame 1 through 4.4 and
no frames on 4.6.10.

## Color in non-summary output (#59)

On `corpus/synthetic/dns_basic.pcap`, TShark 4.0.17, 4.2.2, 4.2.6,
4.4.19 and 4.6.10 print the same selected fields, JSON and EK, hex
dumps and UDP conversation table with and without `--color`. This held
with a pipe and a pseudo-terminal using `TERM=xterm-256color`.
`--color=always` and `--color=never` fail with status 1.
From 4.2, `--color -Tpdml -edns.id` adds packet foreground and
background attributes, and `--color -Tjsonraw -j frame` adds coloring
rule fields. In 4.0, both formats omit this metadata. See
`color()` in `tools/oracle/hex_dump.py`.

## The packet list: text, tabs and PSML (#61)

Observed on 4.0.17, 4.2.2, 4.4.19 and 4.6.10 with `tools/oracle/packet_list.py`, which compares the lines of all corpora and of
three generated captures (types of HTTP bodies, protocols that oxishark does not read, 12,800 first packets of a stream). **[4.x]** marks what only
some releases do.

- **TCP notes in front of the ports** stand in this order: `[TCP ZeroWindowProbe]`, `[TCP ZeroWindowProbeAck]`, `[TCP ZeroWindow]`,
  `[TCP ACKed unseen segment]`, `[TCP Previous segment not captured]`, one of `[TCP Fast Retransmission]`,
  `[TCP Spurious Retransmission]` and `[TCP Retransmission]`, `[TCP Out-Of-Order]`, `[TCP Port numbers reused]`, then
  `[TCP Window Update]`, `[TCP Window Full]`, `[TCP Keep-Alive]`, `[TCP Keep-Alive ACK]`, `[TCP Dup ACK F#N]`.
  Not every pair occurs in the captures; oxishark marks the others. `Urg=N` stands between `Win` and `Len` when the URG flag is set.
- **A segment of a longer message.** **[4.0, 4.2]** the line of a segment that waits for more ends with ` [TCP segment of a reassembled PDU]`, but not
  when a message begins inside the segment, after the end of another one or an empty line. **[4.4, 4.6]** there is no such text. A segment that brings
  what was asked for, after which the reader asks for more, ends with ` [TCP PDU reassembled in N]`.
- **HTTP.** The type of a body follows the first line after two spaces: `HTTP/1.1 200 OK  (text/html)`. JSON makes the protocol `HTTP/JSON` and adds
  `, JSON (application/json)`; XML types make it `HTTP/XML` and add nothing. **[4.4, 4.6]** other types that end in `+json` add `, JSON (json)`. `application/octet-stream`,
  an empty body and the answer to `HEAD` add nothing. Two messages that end in one frame stand one after the other. A body that cannot be uncompressed shows no type.
  The bytes count more than the type: a body that starts with `<?xml` is `HTTP/XML` under `text/html` too, one with the signature of JPEG is shown as a picture whatever its type, and an MP4 file changes the protocol to `MP4`.
- **What else the run does can change a line.** A chunked body without data adds ` [Last Chunk]`, but only when something besides the list reads the packets: a display filter,
  `-z io,phs`, `-z io,stat`, `-z hosts`, `-T fields` and the other outputs of selected fields, or a statistic with a filter. With `-z conv,tcp`, `-x` or `-T psml` it is not there.
- **TLS version in the Protocol column.** For a ClientHello **[4.4, 4.6]** take the last version in `supported_versions` unless the server has already
  chosen one; **[4.2]** takes the version of the record. Early data makes the stream `TLSv1.3` from the next frame on.
- **TLS messages in parts.** A handshake record that holds only the start of a message shows `[Certificate Fragment]`, with the name of the message. An encrypted record whose first bytes happen
  to look like such a start, a known type and a length below 65,536, shows it as well.
- **Neighbor discovery.** A source link-layer option adds ` from ` and the address, a target one ` is at `, in the order of the options and for all five message types.
- **Names of ports.** With `-N t` the lines of UDP name both ports, `italk(12345) → 12346 Len=0`, but that of the first datagram of the run has numbers. **[4.2]** TCP
  lines have numbers only; **[4.4, 4.6]** they have names as well: `41500 → http(80) [SYN]`.
- **Accurate ECN.** When the last SYN has the flags AE, CWR and ECE, and the last SYN-ACK has CWR, CWR and ECE, AE, or AE and CWR, all later segments show the
  three flags as a number behind the others: `[ACK, ACE=0]`, `[PSH, ACK, ACE=5]`. After another SYN-ACK they are names.
- **IPv6 extension headers.** With segments left in a routing header the destination column shows its last address (types 0, 2 and 3) or its first one (type 4);
  a home address option gives the source column. oxishark marks these lines.
- **Pings in a tunnel** show the TTL or hop limit of the inner packet. Behind an IPv4 authentication header there is no `ttl`.
- **DNS.** An operation, a response code or a record type without a name has its number: `Unknown operation (3)`, `Unknown error (12)`, `Unknown (53)`; all 65,536
  types were compared. **[4.0]** knows no `AVC`, `DOA`, `AMTRELAY`, and has `MAILA` and `MAILB` the wrong way round. `RESINFO` and `WALLET` have a name from **[4.4]** on,
  `DSYNC` from **[4.6]** on. Behind the type of an answer stand its values for the common types, nothing for others, and for 21 types (`MD`, `MF`, `MB`, `MG`, `MR`,
  `NULL`, `MINFO`, `RP`, `AFSDB`, `X25`, `ISDN`, `RT`, `NSAP`, `NSAP-PTR`, `PX`, `GPOS`, `APL`, `DHCID`, `NSEC3PARAM`, `TLSA`, `HIP`) the name that the record belongs to, if
  it has data: `MINFO a.example`. An `A` record of class CH is `A host.local/0402`, with the address in octal, and one of another class just `A`; **[4.0]** shows an IPv4
  address in every class. oxishark has no fields for the values of `NXT`, `KX`, `A6`, `URI` and `WINS-R` and marks these lines.
- **DHCP.** The transaction ID has no leading zeros: `Transaction ID 0xa1b2c3d`. With port 4011 at either end the text begins with `proxyDHCP`.
- **HTTP headers with a token.** `Authorization` and `WWW-Authenticate` with an NTLM token add ` , NTLMSSP_NEGOTIATE` and the like to the first line.
- **Repeated probes of a closed window** with the first byte of a message have no `[TCP segment of a reassembled PDU]` from the second one on **[4.2]**.
- **Packets cut by the capture.** The records of TLS behind a cut segment can be read with another version or from another place.
  A packet that lacks nothing but padding or a frame check sequence ends with `[Packet size limited during capture]` too.
- **[4.6.4]** takes the data of pings for that of HiPerConTracer more often than 4.6.10: `Echo (ping) request  id=0x4f58, seq=1/256, ttl=64 (SendTTL=104, Round=97)`.
- **Lost and repeated data in TLS.** **[4.4, 4.6]** after a record boundary was in a segment that came late, a complete record later in that direction can be shown as
  a plain TCP segment. oxishark marks all data in that direction from there on. **[4.6]** a late FIN without data, or a late segment without ACK, is called
  `[TCP Retransmission]` where oxishark has `[TCP Out-Of-Order]`; it is marked as well.
- **Long lines.** The Info text is cut behind 4,095 bytes, seen with an address of 4,100 letters in a `GET` and with a DNS response of 300 records.
- **Bytes behind the IP packet** in an Ethernet frame, other than padding to 60 bytes, can end the line with `[Malformed Packet]` **[4.4, 4.6]**.
- **Data on unknown ports is looked at.** Many protocols take a stream because its first data looks like theirs, and keep it. Seen with ping: 16 bytes of
  data, or a plausible time in microseconds at bytes 8 to 15, are taken by a protocol for round-trip measurements. UDP port 60001 belongs to a protocol that takes only 38 bytes or more
  and leaves the rest as UDP data. The ports that a protocol owns were read from `tshark -G decodes`.
  **[4.6]** takes a TCP stream for SSH on any port when its data begins with `SSH-`.
  Some conversations are announced by another one: RTP by SDP or RTSP, the data of FTP by `PORT` or the answer to `PASV`.

### The columns as fields (`_ws.col.*`, #1241)

Observed on 4.0.17, 4.2.2, 4.4.19 and 4.6.10 with `-r web/examples/small.pcap -T fields` (and `json`, `ek`, `pdml`) and `-e` with the names of columns;
`tools/oracle/packet_list.py` compares all seven for its captures.

- **Names. [4.0]** has only names made from the titles: `_ws.col.No.`, `_ws.col.Time`, `_ws.col.Source`, `_ws.col.Destination`, `_ws.col.Protocol`,
  `_ws.col.Length` and `_ws.col.Info`. Any other name that starts with `_ws.col.` is accepted and gives an empty value (oxishark refuses it).
  **[4.2 and later]** the columns are `_ws.col.number`, `cls_time`, `def_src`, `def_dst`, `protocol`, `packet_length` and `info`. The names by title still
  work and stand for these: `-E header=y`, the keys of JSON and of EK (`_ws_col_info`) and `name=` in PDML have the new name for both. Another name,
  another case (`_ws.col.INFO`) and a number (`_ws.col.Info#1`) are refused with `Some fields aren't valid` and exit code 1.
- **Spaces and numbers. [4.4 and later]** `-e '_ws.col.info '` and `-e '_ws.col.info#1'` give the value, `#0` and `#2` an empty one. A name by title takes
  neither: `-e '_ws.col.Info '` is refused. With a space in front (`-e ' _ws.col.info'`) the value is empty, unless another `-e` of the command begins with the
  name of a column: then both have their values. 4.2 refuses all of these.
- **Values** are those of the list without padding. `-t` and `-u` change the time. The same column twice fills only the last place, also when it is given once by
  each name.
- **Addresses of cut packets.** Each column has the innermost address that the packet still has: an Ethernet frame that ends behind the source address of its IPv4
  header (30 bytes) has that one as source and the Ethernet address as destination; one of 7 bytes has only a destination. Linux cooked frames without IP have the Ethernet
  address of the sender and no destination. On links without addresses (null, loop, PPP) both are `N/A` when there is no IP header; raw IP (types 12, 14 and 101) does
  the same up to 4.4, and has empty columns on 4.6.10. An IPv4 packet with a source route has the last four bytes of that option as destination.
- **Reports.** `-G fields` lists the protocol `Wireshark Columns` (`_ws.col`) and the seven fields, all `FT_STRING`, from 4.2 on. With `-z io,phs` and a column, 4.2.2 and 4.4.19
  have rows of `_ws.col` in the hierarchy.
- **Filters. [4.2 and later]** `-Y '_ws.col.protocol == "TCP"'` selects packets, and so do `-R` (with `-2`) and the filters of `-z`. All seven are text:
  `_ws.col.packet_length == 54` is an error from 4.4 on, and on 4.2.2 the number is taken as the text `54`. The names by title are not known to filters,
  and 4.0 knows neither. `_ws.col.cls_time` is the time in the format of `-t`; with `-t dd` it counts from the last packet that passed the filter,
  also when no time is printed. The fields are then also in the output of `-T json`, `ek` and `pdml` without `-e` (`"_ws.col": {...}`), and as rows of
  `-z io,phs` on 4.2.2 and 4.4.19; oxishark adds neither. `-Y _ws.col` alone takes every packet; oxishark does not know this name.
  `tools/oracle/packet_list.py` compares six filters for each of its captures.

### PSML

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10,
`-nr docs/samples/dns_basic.pcap -Tpsml -Y ipv6 -td` prints one
packet with number 3 and time 1.000000. The seven section values
have no column padding. An empty selection keeps the structure
and closing tag. In `tools/oracle/text_summary.py` only the creator
attribute is normalized, since it identifies the producing tool.

### Echo

With `-nr corpus/synthetic/arp_icmp.pcap -T text`, the last two rows
show ICMP and ICMPv6 echo requests. The IPv4 information column has
two spaces before `id=` and ends with `seq=0/0, ttl=64`. The IPv6 row
has one space there and ends with `seq=0, hop limit=64`. With identifier
0xabcd and sequence bytes 12 35 in `tools/oracle/text_summary.py`,
4.0.17 through 4.6.10 show 4661/13586 on IPv4 and 4661 on IPv6.

On the same releases a reply has four spaces before `id=` for IPv4
and one for IPv6. With a request checksum of 0x1234 and the addresses
reversed, replies with 0x1a34 (IPv4) or 0x1134 (IPv6) append
` (request in N)`. Two identical requests select the second frame.
Repeating the reply gives no suffix. Neither does a pair with both
checksums set to zero. See `echo_replies` in `tools/oracle/text_summary.py`.

### ARP

With `-nr corpus/synthetic/arp_icmp.pcap -Y arp -T tabs` the two MAC
addresses flank the arrow. The info columns are `Who has 10.0.0.1?
Tell 10.0.0.5` and `10.0.0.1 is at aa:bb:cc:00:00:02`. In the
`arp` cases in `tools/oracle/text_summary.py`, a request from
0.0.0.0 with an all-ones target MAC prints `Tell 0.0.0.0` through
4.4.19 and `(ARP Probe)` on 4.6.10. With matching IPv4 addresses,
a zero target MAC gives an announcement and all ones give a
gratuitous request. Duplicate address warnings are tracked in #521.

**RARP and the other operations (#1452).** An Ethernet frame of type 0x8035 is `arp` like one of type 0x0806: the same fields, padding and
lines, whatever the operation is. The operation alone gives the protocol column and the text, the same on 4.0.17, 4.2.2, 4.4.19 and 4.6.10 (S and T
are the sender and the target, as MAC or IPv4 address):

| `arp.opcode` | protocol | text |
| --- | --- | --- |
| 3 | RARP | `Who is T-MAC? Tell S-MAC` |
| 4 | RARP | `T-MAC is at T-IP` |
| 5, 6 | DRARP | as 3 and 4 |
| 7 | DRARP | `DRARP Error`; the frame has no `arp.dst.proto_ipv4` |
| 8 | Inverse ARP | as 3 |
| 9 | Inverse ARP | `S-MAC is at S-IP` |
| 10 | ARP | `ARP NAK` |
| 11 to 22 | MARS | `MARS request from S-MAC at S-IP`, and so on |
| 23 | MAPOS | `MAPOS UNARP request from S-MAC at S-IP` |
| 24, 25 | ARP | `Experimental 1 ( opcode 24 )`, `Experimental 2 ( opcode 25 )` |
| 0, 65535 | ARP | `Reserved opcode 0` |
| others | ARP | `Unknown ARP opcode 0x001a` |

## Duplicate IPv4 warnings in ARP summaries (#521)

In `tools/oracle/text_summary.py`, append an announcement for 10.0.0.1 by
aa:bb:cc:00:00:01 after the reply from aa:bb:cc:00:00:02. All five
profiles append ` (duplicate use of 10.0.0.1 detected!)` to the third
row, even with `-Y 'frame.number == 3'`. Repeating the announcement
after 36000 seconds still warns. The first hardware address remains
the reference, and its own announcements do not warn. Two probes
from different hardware addresses with source 0.0.0.0 do not conflict.

Ordinary replies also register the target. A distinct target with
a nonzero unicast hardware address determines the displayed warning,
even if the sender conflicts. With zero or multicast target hardware
addresses, or when the sender and target IPv4 addresses coincide,
the sender determines the warning.

### UDP

`tshark -nr docs/samples/dns_basic.pcap -Ttabs` pads the packet
number to five characters, relative time to ten and each IP address
to twelve, retaining spaces next to tab delimiters. The second packet
has info `55555 → 60001 Len=9`. With `-Y ipv6` the only row still
starts with packet 3 at 2.000000. Explicit text and tabs keep the
summary with `-q` or `-Q`. With `-P -x` a blank line separates the
summary and bytes. See `tools/oracle/text_summary.py` on 4.0.17,
4.2.2, 4.2.6, 4.4.19 and 4.6.10.

### The local time (#1241)

`-e frame.time` is the time of the packet in the zone of the machine (`TZ`, or `/etc/localtime`), with nine digits, whatever
`-t` and `-u` say. Observed with eleven zones on 4.0.17, 4.2.2, 4.4.19 and 4.6.10 (`check_local` in `tools/oracle/time_fields.py`):

- Up to 4.4 it is `Nov  4, 2023 17:13:20.000000000 EST`: the day in two columns, and the short name of the zone.
- **Windows** (#1551; all 142 zones with tshark 4.6.10 on Windows Server 2022, `tools/windows/local_time.py`): without `TZ`, or with an
  empty one, the time is in the zone of the settings. Its rules of today hold for the packets of every year: 2006-03-20 12:00 UTC is 08:00 in
  New York, although the summer time began in April then, and a zone that has given up its summer time never had one. oxishark takes offset and
  rules from the registry and has the same times. A `TZ` with an offset (`JST-9`, `EST5EDT`) works as elsewhere. Two things are not copied. A name such
  as `America/New_York`, for which Windows has no file, is UTC with the summer time of the United States for tshark (13:00 for 12:00 UTC in July)
  and plain UTC for oxishark. And tshark has the dates of the United States, those of before 2007 too, for the summer time of every `TZ`, whatever
  rules stand in it (`CET-1CEST,M3.5.0,M10.5.0/3`), which oxishark obeys. Where a time has the name of its zone (`-T pdml`, `frame.time` up to 4.4),
  that is the offset (`-0500`).
- 4.6 writes `2023-11-04T17:13:20.000000000-0500` in `-T fields`, `json`, `ek` and `pdml`.

`-e frame.time_utc` (4.2 and newer) is the same time in UTC: `Nov  4, 2023 21:13:20.000000000 UTC`, on 4.6 `2023-11-04T21:13:20.000000000Z`.

A `TZ` that names no zone (`Foo/Bar`, `garbage`, `posix/Europe/Paris`, `:`) is no error: tshark shows UTC, and 4.2.2 takes the letters at the start of `TZ` as the name (`Foo`); a number after them is the offset in hours to the west (`foo5` is `foo`, five hours behind). With a second name (`foo5bar`, and `EST5EDT` where the machine has no file of that name, as on Ubuntu 26.04) that is the one of summer time, from the second Sunday of March to the first one of November. `oxishark` does the same (#1442). Not the same: `TZ=` (empty) is `Universal` with 4.2.2 and `UTC` here, and a name of more than seven letters is `UTC` here. Where the machine has a file `posixrules`, the C library takes the dates from it, which differ before 2007.

### Dates in a display filter (#1241)

`frame.time`, `frame.time_utc` (from 4.2 on) and `frame.time_epoch` are the same moment in a filter, and a date in quotes is compared
with them: `frame.time >= "2023-11-14 22:13:20"`. Measured on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 with the clocks of five zones
(`tools/oracle/dates.py`).

- **Forms:** `2023-11-14`, `2023-11-14 22:13`, `2023-11-14 22:13:20.5`, the same with `T` between date and time, and
  `Nov 14, 2023 22:13:20.5`. From 4.2 on also `Nov 14, 2023`, `November 14, 2023 22:13` and seconds since 1970 (`1700000000.5`).
  A day past the end of its month counts on into the next (`2023-02-30` is March 2), and a minute can have seconds 60 and 61.
- **Zone:** without one the date is in the zone of the machine (`TZ`), also for `frame.time_utc`. At the end can stand `Z`, `UTC`, `+01:00`,
  `-0500` or `+01`. From 4.2 on a blank can be in front of an offset, and `GMT`, `UT`, `EST`, `EDT`, `CST`, `CDT`, `MST`, `MDT`, `PST`, `PDT` and the
  letters of military time are read too (`A` is one hour ahead of UTC, `N` one behind, `J` the local time); no other name is (`CET`). Behind a
  date with `T` only `Z` or an offset can follow, without a blank.
- **When the clock changes** a local time can be there twice or not at all. In New York the first of the two counts, in Berlin and on
  Lord Howe Island the second. A missing half past two is half past three there. In a list of dates (`in {..}`) the choice of tshark depends
  on the dates before; `oxishark` always makes the same one.
- **Without quotes** dates work too: `frame.time > 2023-11-14`, and from 4.2 on `2023-11-14T22:13:20Z`. An offset after a plus is a calculation:
  `2023-11-14T22:13:20+0100` is 100 seconds later.
- **Types:** dates and durations (`frame.time_relative`, `tcp.time_delta`) cannot be compared, and a duration takes no text in quotes. On 4.0
  `frame.time_epoch` is a duration, and `frame.time` cannot be calculated with. `contains`, `matches`, slices and `string()` do not take a time.
- **Not the same here**, on purpose: texts that tshark takes by accident are errors (`"--5"`, `"1.2.3"`, `"."`, `"22:13:20,"` and more than nine digits behind the
  point, which tshark reads as none). On 4.0 an hour alone (`"2023-11-14 22"`) and a blank in front are errors here, while the forms of months of 4.2 are
  read. `2023-11-14 < frame.time` without quotes is an error from 4.4 on, and here it is not. Up to 4.4 tshark
  compares only the lowest 32 bits of the seconds, so a date more than 68 years away from the packet gives the opposite answer.

## UDP summary timestamps (#59)

With `-nr docs/samples/dns_basic.pcap -Ttabs -Y dns`, the second
displayed packet shows 1.000000 with `-t d` and 2.000000 with
`-t dd`. Both modes initially show zero on 4.0.17, 4.2.2, 4.2.6
and 4.4.19, and a blank column on 4.6.10. The summary also applies
`-u hms` to relative times. On the nanosecond variant generated by
`tools/oracle/text_summary.py`, the same UTC clock time ends in
.123456789 on the earlier profiles and .1234567Z on 4.6.10.
UTC dates retain all nine digits with a final Z only on 4.6.10.

## Hexadecimal frame dumps (#59, #61)

For `-x`, 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 agree on 16 bytes
per line, lowercase hex and printable ASCII from space through tilde.
`--hexdump noascii` keeps the spaces before the omitted text.
`--hexdump delimit` wraps the text in pipes. A separator line follows
each selected frame, including a zero-byte record. With `-S` the line
contains the given text. The offset width uses the last byte position,
with at least four digits. See tools/oracle/hex_dump.py for the change
from 65536 to 65537 bytes and the full byte range.

OxiShark currently has only the original frame data source. Its dumps
do not include extra buffers created by other analyzers. Verbose protocol
trees remain unsupported; `-P -x` prints the summary line above the bytes.

### Packet blocks and interface offsets (#55)

Run `python3 tools/oracle/packet_blocks.py` with TShark 4.0.17, 4.2.2,
4.2.6, 4.4.19 or 4.6.10. All five print the same frame numbers, timestamps,
wire lengths and captured lengths on the little-endian, big-endian and
combined inputs. Packet Blocks (type 2, drop count 42) and Enhanced Packet
Blocks (type 6) give the same results. The microsecond interface shifts
11.234567 by +7 seconds to `18.234567000`. The nanosecond interface shifts
12.456789123 by -3 seconds to `9.456789123`. Each section starts a new
interface list. Frame numbers continue across sections.

### Offline logging (#59)

With `-nr - -Tfields -eframe.number -eudp.srcport` on dns_basic.pcap,
all five releases accept error, critical, warning, message, info, debug
and noisy. Both `--log-level InFo` and `--log-level=InFo` work. The
output bytes stay the same. Verbose plugin listings on stderr depend
on the installation. Invalid levels such as warn, fatal, 1 and a value
with trailing whitespace give exit 1. With no value, 4.6.10 says
`option requires an argument: log-level`. Earlier profiles say
`Option "--log-level" requires a value.` See `tools/oracle/log_level.py`
for the output and first diagnostic line comparisons.

With debug logging, `--log-domains` selects domains by whole name,
ignoring ASCII case. A leading ! excludes the entire list. A comma
or semicolon separates names, spaces are significant, and the last
option replaces the previous list. Empty text and ! alone leave
logging enabled. A single comma allows Main on 4.0.17 and suppresses
Plugins on the four later builds. The oracle checks the startup domain
when available and applies the same selections to the local Capture
message. The diagnostic for a missing argument follows the log-level
version split.

With `--log-file run.log` and the same capture, the reference creates
an empty file at the default threshold on the five test installations.
With `--log-file=run.log --log-level=debug`, startup messages appear in
both the file and stderr. The packet rows stay unchanged. A missing
parent directory gives status 1. An empty path is a missing argument
through 4.4 and a file open error on 4.6.4 and 4.6.10. OxiShark supports a single new
log file and logs its own Capture message.

### Hex timestamps (#59)

With TShark 4.6.10, `--hexdump time` adds a line before each displayed
frame. On classic pcap the fractional part has six or nine digits according
to the magic number. The default and `-t r` use the first input timestamp.
Mode `e` prints epoch seconds. Mode `d` uses the preceding captured frame
and `dd` uses the preceding displayed frame. A missing predecessor produces
a blank line. Equal timestamps produce a numeric zero. Negative subsecond
differences retain the minus sign before zero. Reproduce with the generated
eight-record captures in `tools/oracle/hex_dump.py`, with and without the
filter selecting records two and four. TShark 4.0.17, 4.2.2 and 4.4.19
reject the time option.

In 4.6.10 `--hexdump time -t e.3` renders 1.123456789 as 1.123.
A subsequent `-t d` preserves three digits, `-t .6` preserves epoch
mode and `-t .` restores interface precision. A negative 9 ns delta
prints as -0 with `-t d.0`. The suffix leaves selected epoch and
relative fields unchanged in 4.2.2, 4.2.6, 4.4.19 and 4.6.10. On 4.0.17
`-t e.3` exits 1. See `tools/oracle/hex_dump.py`.

With TShark 4.6.10 and `TZ=America/New_York`, `--hexdump time -t ad`
at Unix second zero and 123456789 ns gives `1969-12-31 19:00:00.123456789`.
Mode `adoy` uses `1969/365` and `a` omits the date. All retain the full
fraction without a Z. The offset changes at seconds 1710054000 and
1730613600. See the mixed pcapng and nanosecond pcap comparisons in
`tools/oracle/hex_dump.py`, also with UTC, Kathmandu and an empty TZ.

With 4.6.10 the UTC forms ignore the process time zone. For microsecond
pcap `-t u` prints `00:00:04.000200`. For nanosecond pcap it truncates
to seven fractional digits and appends Z (200 ns gives `00:00:04.0000002Z`,
999999999 ns gives `.9999999Z`). Both `ud` and `udoy` preserve the full
precision, always append Z and prefix the clock with a calendar or ordinal
date and a space. For example 951782400 seconds gives `2000-02-29` or
`2000/060`, while 4107542400 gives `2100-03-01` or `2100/060`.

With the mixed pcapng in `tools/oracle/hex_dump.py`, TShark 4.6.10 uses
the current interface even for deltas. The digit count is the number of
whole powers of ten in the units per second, capped at nine. For example,
128 ticks per second gives two digits. Mode `u` adds Z only at seven or
more digits and truncates to seven. At zero digits there is no decimal
point, `ud` retains Z and `udoy` drops it. Simple packet blocks give a
blank line. The next delta is blank too, except for `dd` when the block
was filtered out.

On 4.6.10 `--hexdump time -u hms` affects `-t d` and `-t dd` only.
Relative, epoch and UTC modes keep the same output as `-u s`. The
first missing delta stays blank. A negative delta starts with a minus
and a space. 3661.012145 seconds prints as `1h  1m  1.012145s`.
Hours continue past 24. For very large classic pcap gaps the observed
hours and seconds components follow signed 32-bit seconds, while minutes
follow the unsigned magnitude. A gap of 2147483648.000100 seconds
prints as `-596523h 14m -8.000100s`.

### Simultaneous fields and capture output (#47)

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, running
`tshark -n -r corpus/loopback/dns_loopback.pcap -T fields -e frame.number -E header=y -E bom=y -w out.pcapng`
prints just the two frame numbers (hex 31 0a 32 0a), with or without
`-P`. A named capture destination suppresses both preamble elements while
retaining the matching field rows. OxiShark reserves binary stdout for
capture-only use.

## Statistics: `-z io,phs` (#199)

All observations are tshark output (4.2.2 locally, 4.4.19 and 4.6.10 for the version notes);
`tools/oracle/stats.py` compares the tables byte for byte.

**Format.** `tshark -r f.pcap -q -z io,phs` prints a blank line, 67 `=`, `Protocol Hierarchy Statistics`,
`Filter: <filter>` (empty if none), a blank line, one line per node, and the 67 `=` again. A node
line is two spaces per level of indent plus the name, padded to 40 columns, then
`frames:N bytes:M`. Bytes are the reported frame lengths. Siblings are in the order their protocol
was first seen. An empty capture prints the header and footer only. Levels from 17 on keep the
indent at 32 columns and prefix the name with `...` (seen with 16 nested `iperf3` layers).
`-z io,phs,<filter>` takes everything after the first comma as the filter; an invalid filter prints
`tshark: Couldn't register io,phs tap: Filter "x" is invalid - ...` and exits 1. A frame the `io`
taps skip (an ICMP error whose quoted packet is cut) is absent too.

**The `frame` root.** 4.6.x always prints a first `frame` line (the sum of everything). 4.2 and 4.4
print it only if some filter or field of the command line (`-Y`, a `-z` filter, `-e`) names a
`frame` field. 4.2 and 4.4 have the `tcp.segments` pseudo-protocol; 4.6 does not.

**Chain of a frame.** The path of a frame is its top-level protocol items without `geninfo` and
`frame` (what `frame.protocols` holds), with the `data` wrapper shown as `data`. Verified: the
sum of the per-frame results of `-z io,phs,frame.number==N` equals the unfiltered tree.
Repeated protocols nest (`http:http:http` for three messages in one segment). Quoted packets in
ICMP errors and `data` or `ethertype` inside a protocol add nothing.

**Truncated layers.** A layer given `cap` captured and `rep` reported bytes is entered once the
captured length reaches its `enter` size, otherwise `_ws.short` (rep >= enter) or `_ws.malformed`
is the only item. After it is entered, `need > rep` adds `_ws.malformed`, else `need > cap` adds
`_ws.short`. Measured by truncation sweeps:

| layer | enter | need |
|---|---|---|
| eth | 14 | 14 |
| vlan tag | 2 | 4 |
| ip | 1 | max(20, ihl*4) |
| ipv6 | 0 | 40 |
| tcp | 4 | 20, 16 with a header length below 20 (see "The chain of single frames") |
| udp | 4 | 6 to read length, then 8 for a valid length |
| icmp | 6 | 8, types 13 and 14: 20, types 17 and 18: 12 |
| icmpv6 | 0 | 8, types 130 to 132: 24 |
| arp | 2 | 8 + 2*(hln+pln) |
| raw | 0 | 8 |
| null | 4 | 4 |
| sll | 4 | 16 (sll2: 20) |

**IPv6 option lengths (#362).** In `tools/oracle/ipv6_extensions.py`
the last byte of a Hop-by-Hop or Destination Options header starts PadN.
On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, the first UDP byte supplies
its length. With eight UDP bytes reported, source port 1792 (length 7)
preserves UDP and 2048 (length 8) gives `_ws.malformed` without ports.
A capture ending before the length gives `_ws.short`. For type 0x63,
`-V` shows flags, instance ID and sender rank before checking the full
length. A snapshot ending within those four bytes is short even if the
declared length would overrun the packet.

**IPv6 extension boundaries (#269).** On 4.0.17, 4.2.2, 4.2.6, 4.4.19
and 4.6.10, `python3 tools/oracle/ipv6_extensions.py` compares 241
per-frame `-z io,phs` tables. A snapshot inside the fragment header ends
in `ipv6:_ws.short` (edge_seed1 frame 3829). A non-atomic fragment with
captured payload gives `ipv6:data` (1049). When only its eight-byte
header is present, a declared IPv6 payload of eight gives
`_ws.malformed`, while a larger declared length ends at `ipv6`
(edge_seed2 frame 1004). Atomic fragments can continue to UDP, as can
complete routing, hop-by-hop and destination headers.

**Short UDP headers (#356).** On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10,
`-q -z io,phs,frame.number==1163` and the same command with 1440 on
`edge_seed2.pcap` end at UDP. The length is less than eight so no checksum
is needed. IPv6 length zero uses the enclosing length instead. With exactly
eight bytes on the wire it has no payload and no exception. See
`short_headers` in `tools/oracle/udp_fragments.py` for all captured and
reported sizes from four to eight and declared lengths zero to nine.

**Direct IPv6 with a different version (#267).** Run `-q -z io,phs,frame.number==400`
on `corpus/generated/rawip_229_seed1.pcap`. When a byte is present and its high
nibble is not 6, link type 229 gives `ipv6` on 4.0.17, 4.2.2, 4.2.6 and 4.4.19,
and `raw:ipv6:data` on 4.6.10. Ethernet with EtherType 0x86dd gives
`eth:ipv6:data` on all five. This happens even for a single captured byte.
Without that byte or with version 6, the usual short and malformed checks apply.
See `ipv6_versions` in `tools/oracle/stats.py`.

IPv4 skips tcp, udp and icmp if the reported payload is 0. A payload no dissector claims is
`data` when something was captured; a non-first IPv4 fragment is `data`. A UDP payload beyond
udp.len 8 with nothing captured is `_ws.short`; with nothing reported `_ws.malformed`.

**Port tables.** Which application protocol tshark names for a port (`tcp:ssh`, `udp:ntp`, `mdns`,
`llmnr`, `ssdp`, ...) is scanned from the binary by `tools/oracle/scan_protocols.py`, which writes
`crates/oxishark-core/src/protoports.rs` (per version bits 4.0, 4.2, 4.4, 4.6.0 to 4.6.9, 4.6.10). The lower port is tried
first; an unnamed claimed port ends the search. `ssh` with 4 or fewer reported bytes is malformed.

**Cut payloads of these protocols (#1286).** Swept on 4.2.2, 4.4.19 and 4.6.10 with every protocol of the tables, eight payloads
of 100 bytes and 14 cuts (34,384 frames). A UDP payload of which nothing was captured is `udp:_ws.short`, whatever the port.
Some protocols read their whole payload, so any cut of it puts `_ws.short` behind the name: over TCP `ssh`, `rtsp`, `rsync`,
`memcache`, `discard` and `chargen`, over UDP `bfd_echo`, `discard`, `chargen` and, from 4.4 on, `syslog`. TCP with
nothing captured of the payload is `tcp`. `echo`, `daytime`, `time`, `rpc`, `gopher`, `pop`, `nntp`, `nbss`, `lpd`, `socks`,
`irc`, `vnc` and `resp` never got an exception. What the others read depends on the payload; oxishark shows their bare name
(#891). **[4.6]** a cut `rsync` payload in a first fragment has no exception with TCP reassembly on (not modelled).
A `who` packet (UDP 513) has 60 bytes and 24 for each of up to 42 users; what follows is not read. One that ends inside a
field is `who:_ws.malformed`, and `who:_ws.short` if the field would have ended on the wire (#1301; every length up to 140 bytes
and every cut of it, on 4.2.2, 4.4.19, 4.6.4 and 4.6.10; the content does not matter).
See `ports()` and `who()` in `tools/oracle/hierarchy.py`.

**IP protocols** with their own name: igmp 2, igrp 9, dccp 33, xtp 36, rsvp 46/134, dsr 48, esp 50,
swipe 53, nhrp 54, mipv6 62/135, clnp 80, vines_frp 83, eigrp 88, ospf 89, ax25 93, etherip 97,
pim 103, lwl4 106, ipcomp 108, vrrp 112, pgm 113, l2tp 115, sctp 132, udplite 136, mpls 137, hip
139, shim6 140, eth 143, ax4000 173, ncs 224 (4.6 also nsh 145, ple 147). Others are `data`. Behind IPv6 there
is no mipv6 for 135 and no shim6; for short packets see "IP packets that end in or before the next header".

**TCP analysis and reassembly.** A retransmission or out-of-order frame has no application layer, nor has a
spurious retransmission. Up to 4.4 the latter is dissected with `-o tcp.desegment_tcp_streams:FALSE` (4.2.2 and 4.4.7: a `GET` sent
again after its ACK is `tcp:http`, on port 5001 text is `tcp:data`; 4.6.4: `tcp`). A fast retransmission (three duplicate ACKs
before it) is dissected up to 4.4. 4.6.4 does so only for one that completes a message; one that repeats what was
seen shows no application layer and no fields of one, with reassembly on and off. oxishark follows that with reassembly off only. The pending segments of a reassembled PDU show only `tcp`; the last one shows the
message chain (`http`, then `data-text-lines` for a `text/*` body or `data` otherwise when the body
came in separate segments), then `tcp.segments` (4.2 and 4.4), then any remaining messages. When the
whole segment belongs to the message `tcp.segments` comes last, also with more messages in the segment (4.2.2,
`corpus/http_cuts`); on a FIN with no data that ends a response it comes first and `http` below it. See the
next paragraph for probes.

**The chain of single frames (#650, #658, #659).** Observed on 4.2.2, 4.4.7 and 4.6.4, with `-q -z io,phs,frame.number==N`
per frame on hand-made captures; `python3 tools/oracle/hierarchy.py` compares about 5000 of them. The releases agree
except where a version is named.
- *Quotes in ICMP and ICMPv6 errors.* A quoted packet that ends before its lengths say
  (`udp.length` 40 with the header alone) is no exception, in the tree or for `-Y _ws.malformed`. (The length of the
  original datagram in the error itself can be one: see "ICMP and ICMPv6 fields".) A quoted datagram still
  shows its application protocol up to 4.4 (`icmp:dns`), **[4.6]** none (`icmp`); a quoted TCP segment shows none, although `http.*`, `dns.*` and
  `tls.*` fields are there. A quote the capture cut keeps the frame out of the tap (as for `io,stat`); a protocol
  number without a dissector needs only the IP header, UDP, ICMP and ESP eight bytes, TCP 20. What the others need was swept for all 256
  numbers, with zeros and with real packets (4.2.2, 4.4.7, 4.6.4): most want the whole packet they announce; DCCP its data offset (9 bytes when that is
  less than 12), OSPF all of version 2 and 3 and else 14, PIM all of version 2 and else 4, VRRP the 8 bytes of its header and the
  addresses it counts, L2TPv3 4 of a data message, SCTP all chunks (16 when the first has length 0), IPComp 4, protocol 173 16 and
  protocol 224 12. Not modelled: a PIM register (34), SCTP DATA **[4.4, 4.6]** (without the user data), EtherIP (16), UDP-Lite, the rest of random contents.
- *Keep-alive probes.* The repeated byte is `data` on every port, but nothing when it belongs to a
  message of several segments, finished or not. For HTTP, DNS, TLS and SSH that is known (SSH puts its packets together from the
  identification line to NEWKEYS). Of the other protocols some never wait (FTP, Telnet, POP, IRC and more, `Waits::of` in `protoports.rs`);
  for the rest, and behind a `101`, oxishark shows `tcp`, which is right while a message is
  unfinished or came in pieces (SMTP on port 25: `EHLO`, ` a\r\n`, ACK, `\n` again) and wrong behind a whole one (`EHLO a\r\n`: tshark `tcp:data`).
- *Zero window probes* are new data and go to the protocol of the port or the conversation. A protocol that waits for more
  than one byte shows `tcp` (SMTP, MQTT); oxishark shows that for all protocols that may wait, some of which read the byte (SMB: `tcp:nbss`).
- *Missing data is `_ws.unreassembled`* instead of `_ws.malformed` in a first IPv4 fragment (`-o ip.defragment:FALSE`)
  once the IP header is complete, and above TCP whenever the segment is not put together with others: an IP
  fragment, a segment the capture cut, or `-o tcp.desegment_tcp_streams:FALSE`. There it does not matter what is wrong: 47 bytes
  of NTP on port 123, a DNS message that runs past the segment, one of 3 bytes and one with a reserved label all end so. `_ws.short` stays when the
  read that fails ends inside the segment.
- *DNS over TCP.* As over UDP the `dns` node needs the identifier and the flags (six bytes with the length). A malformed
  message does not stop the next one in the segment: `dns:_ws.malformed:dns`; messages of 0 to 3 bytes are
  `_ws.malformed` alone, one after the other (34,000 zero bytes to port 53: 17,000 nodes). When a segment completes a message whose length was known,
  `tcp.segments` (4.2, 4.4) comes behind that message and before the next ones: `dns:tcp.segments:dns`; when only one byte of the length was there,
  at the end. A name that reaches a reserved label or a pointer past the message is
  an error also when the capture cuts the message later: `_ws.malformed` over UDP, `_ws.unreassembled` over TCP, where the segment is cut.
- *NTP.* A header that ends early is `_ws.short` when the field that is cut ends inside the message, else `_ws.malformed` (over TCP see
  above). The fields end at 1, 2, 3, 4, 8, 12, 16, 24, 32, 40 and 48; in mode 6 at 2, 4, 8, 10 and 12; in mode 7 at 2, 3 and 4.
- *TCP header.* It is read up to bytes 8, 12, 13, 14, 16, 18 and 20. The first read that does not fit gives `_ws.malformed`
  if it ends past the segment, else `_ws.short`: a segment of 10 bytes cut at 5 is short, cut at 9 malformed. With a header
  length below 20 the reads stop at 16 (**[4.6]** at 14), without an exception. A header that ends in its options is an
  exception only if an option needs the missing bytes. Of an unclaimed payload of two or three bytes one is enough for `data`; a
  longer one needs four, else `_ws.short`. A segment with Riverbed's option 78 shows its payload as `data`.
- *HTTP.* A segment on an HTTP port whose end was not captured ends in `_ws.short` if it starts with a printable byte, one blank line
  (CRLF) in front of it aside; `\r\n\r\nHost: a`, `\nGET / HTTP/1.1` and `\tabc` show only `tcp`. Not modelled: a cut segment
  that goes on behind a complete message (`http:http:_ws.short` for a `GET` and `abcd` cut by one byte), and `_ws.unreassembled` for a chunk
  that runs past a cut segment (**[4.4, 4.6]**). Once a request (any method but NOTIFY, SUBSCRIBE and UNSUBSCRIBE) or a response was read in a conversation, on an HTTP port or by the heuristic, every later
  segment with data is `http` in both directions (`00 01 02` too), except one that waits for the rest of a message. A message
  counts from the segment that completes it: while a response waits for its body or for the FIN, what the other side sends shows
  only `tcp`. Bytes that a complete message leaves of its segment are one more `http` node, unless they start another message that waits.
  Several start lines in one header section are one node. A message that ends in an error (`0\r\n\r` behind the last chunk, see
  "Malformed ends" above) is followed by `_ws.malformed`, or by `_ws.unreassembled` with `-o tcp.desegment_tcp_streams:FALSE`,
  where that is also what a message cut by the end of its segment in the headers or in a chunk shows (`HTTP/1.1` alone). A
  negative `Content-Length` adds no such node.
- *802.1ad.* Two tags in a row are one `ieee8021ad` node, a third one starts another. `vlan` tags have a node each, up to
  20 of them in a frame: the 21st has a node and no fields, and nothing behind it is read (expert info "Too many nested VLAN tags"). Not
  modelled: more than 490 `ieee8021ad` tags, where 4.2.2 ends in `_ws.malformed` and 4.4.7 and 4.6.4 in `_ws.dissector_bug`.
- An unknown EtherType of which nothing was captured adds nothing.
- TCP ports 30013 and 30015 are `saphdb` for a payload of 14 bytes, or of 32 and more with zeros at offset 23 and 28 to 31;
  any other payload is `data`.

**Memory.** OxiShark accumulates counts per path in a tree, so memory depends on the number of
distinct chains, not on the frames.

**Neighbor discovery and quoted payloads (#273).** On 4.0.17, 4.2.2,
4.2.6, 4.4.19 and 4.6.10, `-q -z io,phs,frame.number==3130` on
`edge_seed1.pcap` ends in `icmpv6:_ws.short`. A solicitation or advertisement
needs a 24-byte body including its ICMPv6 header. A cut inside a link-layer
address option produces `_ws.short` if the option fits the reported length
and `_ws.malformed` if it exceeds it. A zero length ends the option walk.
Frames 1013 and 1053 of `nested_seed1.pcap` stop at ICMP and ICMPv6.
An unclaimed TCP payload in the quoted packet adds no `data` node.
The unclaimed UDP control in `tools/oracle/quoted.py` adds `data` on
4.0.17 through 4.4.19 but omits it on 4.6.10. Quoted ports remain visible.

**DNS over TCP without reassembly.** What a segment lacks of a message is looked up by sequence number, not in the order of the frames (4.2.2, 4.4.7 and 4.6.4,
`-o tcp.desegment_tcp_streams:FALSE`): with the middle one of three segments lost, the last one is still `tcp` and the message
behind it `tcp:dns`; the middle one sent later is `tcp`.

**Known differences** (the oracle counts the `io,phs` runs apart, by matching lines, with the floor per corpus in `PHS_MIN` and,
for 4.2, `PHS_MIN_42` of `tools/oracle/stats.py`): see the issues labelled `io,phs` linked from #199. Left on the generated
captures with 4.2.2: LLC and STP behind an 802.3 length, exceptions inside OpenVPN, CLDAP and some NTP messages, a second
`http` node for some messages with contradictory lengths, and HTTP conversations with lost segments.

## Offline file permissions (#59)

On Linux with 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, running
`tshark -n -r corpus/synthetic/arp_icmp.pcap -w NEW` with and without
`-g` created identical permission modes for fresh paths. Umasks 000,
022 and 077 produced 0666, 0644 and 0600 respectively. OxiShark keeps
its existing 0600 ceiling. This check covers offline input only.

## Captured DNS labels (#52)

With TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, compare
`tools/oracle/captured_dns.py` with external resolution disabled.
With `-N d` alone, host fields remain numeric. With `-N nd` or `-N dn`
a UDP response on source port 53 labels subsequent IP host fields,
including when `-Y udp.srcport == 60001` hides the response. A record
whose owner differs from the question supplies the owner name. Answer,
authority and additional sections all contribute. Later records for
the same address replace the earlier name, including a zero TTL.
The fixture exercises compressed names and both A and AAAA records.

## Transport service labels (#52)

With `-Nt -r docs/samples/dns_basic.pcap -q -z conv,udp -z endpoints,udp`,
4.0.17 keeps the numeric port 53. The 4.2.2, 4.2.6, 4.4.19 and 4.6.10
packages display domain in both tables. A later `-n` restores numeric
ports. UDP port 8472 displays otv even on 4.2 where `-G decodes`
does not include that port in the selected bindings. See
`tools/oracle/service_names.py` for IPv4, IPv6, both port directions
and numeric filters.

## Embedded pcapng names (#52)

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, reading stdin with
`-N n -T fields -e ip.src_host -e ipv6.src_host` prints numeric
addresses until a Name Resolution Block supplies a label. For two
names in the same record or two records for the same address in one
block, 4.0.17 uses the last name. The other four versions use the
first. A later block updates both address families on every version.
With `-n` the values remain numeric. See `tools/oracle/name_blocks.py`
for both byte orders and a filter that hides the first three frames.

With `-N nd` or `-N dn` on the same five versions, a captured UDP
DNS answer replaces an earlier block name for subsequent packets.
The next block can replace the DNS name in turn. The DNS response
itself still shows the prior name. The mixed capture in
`tools/oracle/name_blocks.py` interleaves both sources and checks
the same updates with `-Y udp.srcport==60000` hiding the responses.
With `-N d` both address families stay numeric.

## Offline hosts files (#52)

With `127.0.0.1 foo.example alias` in hosts.txt and
`-r web/examples/varied.pcap -c1 -N n -H hosts.txt -T fields -e ip.host`,
4.0.17, 4.4.19 and 4.6.10 print `foo.example,foo.example`. The last
mapping wins within a file and across repeated files. A later `-n`
restores numeric addresses. An unreadable file exits with status 1.
The 4.2.2 and 4.2.6 binaries kept numeric output even with `-N n`.
The same release split appeared on IPv4 and IPv6 documentation addresses
in selected fields, JSON and EK with outbound network calls blocked.

For `-q -N n -H hosts.txt -z conv,udp -z endpoints,ip` the same split
applies. Send a UDP datagram from 192.0.2.1:49153 to 192.0.2.2:49154.
With `192.0.2.1 src.test` in the file, 4.0.17, 4.4.19 and 4.6.10
print `src.test:49153` and leave the unmapped destination numeric.
4.2.2 and 4.2.6 print both addresses numerically. UTF-8 names such as
`café.test` are padded according to byte length. Two addresses mapped
to the same name keep separate endpoint rows. Compared with network
calls blocked, on IPv4 and IPv6, including TCP and UDP tables.

## Default MAC and port names (#52)

Observed with TShark 4.2.2 and outbound DNS blocked (`unshare -rn`):

- `tshark -r corpus/synthetic/link_fields.pcap -c3 -T fields -e eth -e eth.dst_resolved`
  prints `Ethernet II, Src: aa:bb:cc:00:00:01 (aa:bb:cc:00:00:01), Dst: IPv4mcast_fb
  (01:00:5e:00:00:fb)` and `IPv4mcast_fb` on the second frame and `Broadcast` for
  `ff:ff:ff:ff:ff:ff` on the third: MAC names are on by default. Unresolved addresses repeat
  in parentheses. With `-n` the label is `Src: aa:bb:cc:00:00:01, Dst: 01:00:5e:00:00:fb`
  and the resolved fields are numeric. `-N m` gives the default output, `-N t` the numeric
  MAC output.
- On `corpus/synthetic/arp_icmp.pcap` the default text summary shows
  `aa:bb:cc:00:00:01 → Broadcast` for the ARP request; `-n` shows `ff:ff:ff:ff:ff:ff`. The
  ARP reply Info `10.0.0.1 is at aa:bb:cc:00:00:02` stays numeric with a vendor MAC too.
- `-q -z conv,eth -z endpoints,eth` on the same capture shows `Broadcast`,
  `IPv4mcast_fb` and `00:00:00_00:00:00` by default.
- `33:33:00:00:00:02` is `IPv6mcast_02`, `33:33:ff:00:00:0a` is `IPv6mcast_ff:00:00:0a`,
  `33:33:00:01:00:03` is `IPv6mcast_01:00:03`, `01:00:5e:00:01:02` is `IPv4mcast_01:02` and
  `01:00:5e:7f:ff:fa` is `IPv4mcast_7f:ff:fa`: the group bytes without leading zero bytes.
- A vendor block prints a label and the last three bytes for MA-L, MA-M, MA-S and IAB
  blocks alike (`VMware_ab:cd:ef`, `IOGProducts_b1:23:45`, `Teleplatform_f2:f1:23`). The
  group bit is ignored (`01:50:56:00:00:01` is `VMware_00:00:01`); a locally administered
  address (`02:50:56:00:00:01`) and a private MA-M block (`74:1a:e0:91:23:45`) stay numeric.
  `eth.src.oui_resolved` gives the full organization name even with `-n`.
- Port names are off by default: `42230 → 8080` in a TCP summary and
  `Src Port: 1000, Dst Port: 2000` in the UDP label. With `-N t` the label shows
  `cadlock2 (1000)` and `cisco-sccp (2000)`, an SCTP label `m3ua (2905)` and
  `diameter (3868)` (without `-N t` SCTP prints `2905 (2905)`), and the Info column of TCP
  and UDP summaries stays numeric.
- `-N x` exits with status 1 and lists the letters `d g m n N t v`; `-N N`, `-N v` and
  `-N g` alone change nothing in these outputs.

The vendor labels and port names themselves come from tshark's data files, which
OxiShark does not use; see [name-resolution.md](name-resolution.md) for the IEEE and IANA
tables and the measured differences. Reproduce with `tools/oracle/name_resolution.py`.

## Radiotap hierarchy (#277)

Run `tshark -n -r corpus/synthetic/radiotap.pcap -q -z io,phs,frame.number==47`.
On 4.0.17, 4.2.2, 4.2.6 and 4.4.19 this gives
`radiotap:wlan_radio:wlan:_ws.short`. On 4.6.10 an LLC node appears
before the short marker even when no LLC bytes were captured. For the
incomplete beacon in frame 12 the earlier versions include `wlan.mgt`
before the malformed marker and 4.6.10 omits it. Cutting a QoS header
before the control field can leave the chain at the radio layer before
the error. With only four reported bytes after the WEP header in frame
9, the trailer alone contributes no data node. See
`tools/oracle/radio_hierarchy.py` for both reported and capture cuts.

## Authentication Header (#262)

`python3 tools/oracle/ah.py` builds IPv4 and IPv6 frames with protocol 51,
a 24-byte AH (next header 59, length 4) and every capture length through
the header. On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, `-Y ah` first
matches with two AH bytes captured. Both `ah.next_header` and `ah.length`
appear then. `ah.spi` appears at eight bytes as eight hexadecimal digits
after `0x`. `ah.sequence` appears at twelve as unsigned decimal, including
4294967295. The same bytes after protocol 253 do not match.

### What the header protects (#1061)

`python3 tools/oracle/ah_chain.py` puts ICMP or ICMPv6, UDP, TCP, an unknown protocol and
nothing behind headers of 1, 2, 3, 4, 7 and 255 length units, behind two or three headers in a
row, and cuts every frame at every byte on the snapshot and on the wire (tshark 4.2.2,
4.6.4 and 4.0.17, 4.4.19, 4.6.10 alike). Observed:

- The header is `(ah.length + 2) * 4` bytes. The next protocol, named by `ah.next_header`,
  starts there and is dissected as if it followed the IP header: `frame.protocols` reads
  `ip:ah:icmp`, a second header gives `ip:ah:ah:udp`.
- `ah.reserved` (two bytes, `0000`) and `ah.icv` (bytes from offset 12 to the end of the header;
  `<MISSING>` for a header of exactly twelve bytes) come with `ah.spi` and `ah.sequence`. The
  twelve fixed bytes are always read, so a payload cut inside them is malformed (wire cut) or
  short (snapshot cut) and shows only the fields already read; a cut inside the check value
  shows no `ah.icv`.
- Behind IPv6, an authentication header cut off by the end of the packet (IPv6 payload length
  0) is malformed; behind IPv4 it selects nothing. A second header with no bytes left is
  malformed on both.
- With `-o ipv6.defragment:FALSE`, an authentication, hop-by-hop, destination options or routing
  header that goes on in the next fragment ends the first fragment with `_ws.unreassembled`, not
  `_ws.malformed`; bytes that only the capture lacks still make it `_ws.short`. A routing header
  whose own length is too small for its type selects `_ws.malformed` as well (4.2.2, 4.4.19,
  4.6.4 and 4.6.10).
- A UDP length that does not fit the bytes left after the header makes the frame malformed as
  without one. An unknown protocol with a snapshot cut at the end of the header is not a short
  frame, and an ICMPv6 message with no byte at all after it still selects `icmpv6`.
- An authentication header length below 1 (length 0 is 8 bytes, so it overlaps the sequence
  number) is not covered.
- Inside the quote of an ICMP error the header shows its fields without `ah.icv` and without the protocol behind it, as before; tshark shows both (#1112).

## ESP outer header (#285)

`python3 tools/oracle/esp.py` compares direct IPv4 and IPv6 protocol 50
with a protocol 253 control. On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10,
`-Y esp` matches even when a snap length leaves none of the eight bytes
after the IP header. With zero payload length on the wire, only the IPv6
case matches. `esp.spi` first appears after four bytes (1 prints as
`0x00000001`). `esp.sequence` needs eight bytes and prints unsigned decimal.

## DCCP common header (#484)

With IP protocol 33 on IPv4 or IPv6, TShark 4.0.17, 4.2.2, 4.2.6,
4.4.19 and 4.6.10 match `-Y dccp` starting at four bytes, when both
ports first appear. `-e dccp.port` lists source then destination. The
fifth byte supplies the data offset in words. Byte six (0xab) gives
CCVal 10 and checksum coverage 11. The checksum appears at eight bytes
as padded hexadecimal. Byte nine gives type 2 for both 0x04 and 0x05.
These boundaries hold for shorter wire lengths and capture cuts in
`python3 tools/oracle/dccp.py`. With both ports set to 40000 and 61000
and a zero sequence, the `-e dccp` label can append `[Data] Seq=0`.

## OSPF common fields (#471)

With IP protocol 89, versions 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10
first match `-Y ospf` at four captured payload bytes. For `02 01 00 2c`,
`-T fields -e ospf -e ospf.version -e ospf.msg -e ospf.packet_length`
prints `ospf`, `2`, `1`, `44`. Following those bytes with `c0 00 02 01`
gives `ospf.srcrouter` 192.0.2.1. Another four bytes `0a 00 00 01`
give `ospf.area_id` 10.0.0.1. The same cut points and ID format apply
to OSPFv3 over IPv6 and even version 9. Reproduce with
`python3 tools/oracle/ospf.py`.

## SCTP common header (#465)

With 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, use IP protocol 132
and the RFC 9260 common header `11 d7 26 94 12 34 56 78 00 00 00 00`.
With `-n -Y sctp -T fields -e sctp.port -e sctp.verification_tag`
the first column is `4567,9876` and the second is `0x12345678`.
Cutting even the last byte suppresses both the fields and the filter
match. The hierarchy can still list SCTP. With `-e sctp`, the numeric
source and destination ports each appear twice, once in parentheses.
See `tools/oracle/sctp.py` for IPv4 and IPv6, shorter reported lengths,
snapshot cuts, equal ports and a four-byte chunk after the header.

## VRRP header (#453)

In 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, protocol 112 over IPv4
and IPv6 starts matching the bare filter `vrrp` with the first captured
payload byte. The selector `-e vrrp` prints `vrrp` at the same point.
At four bytes, the combined version and type, both nibbles, virtual
router ID, priority and address count appear together in decimal.
For example, `31 ff ff 02` in hex gives 49, 3, 1, 255, 255 and 2.
This also works for unassigned type values and zero priority.
Compare with `python3 tools/oracle/vrrp.py`, including reported lengths
from zero up, a protocol 253 control and RFC 3768 and 9568 layouts.

## IPv4 IGMP membership (#445)

Run `python3 tools/oracle/igmp.py` for synthetic membership messages
under IPv4 protocol 2, including a protocol 253 control. For the
eight-byte query (0x11), the type and version first appear at two
captured bytes. A zero response time indicates v1, a nonzero byte v2.
Reports 0x12 and 0x16 and leave 0x17 need only the first byte.
`igmp.maddr` needs all eight bytes and includes 0.0.0.0.

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 a query with reported
length 12 gives version 3 even with only one byte captured. The group
address remains absent through byte 11. A type 0x22 report with no
group records has no multicast address. The named dissector list in
4.2 and later also contains igmp_v0, igmp_v1 and igmp_v2.

**Other types (#1452).** The same on 4.0.17, 4.2.2, 4.4.19 and 4.6.10, for every type with one to 24 bytes:

| type | `igmp.version` | `igmp.maddr` | bytes needed |
| --- | --- | --- | --- |
| 0x00 to 0x0f | 0 | bytes 8 to 11 | 20 |
| 0x11 (v1, v2), 0x12, 0x16, 0x17 | 1 or 2 | bytes 4 to 7 | 8 |
| 0x11 (v3) | 3 | bytes 4 to 7 | 12 and the sources |
| 0x1e, 0x1f (traceroute) | none | bytes 4 to 7 | 24 |
| 0x22 | 3 | one per record | 8 and the records |
| 0x13, 0x14, 0x40 to 0x42 | DVMRP, PIM 1 and IGAP: no `igmp` field | | |
| 0x23 to 0x25 to 224.0.0.22, 0xfc to 0xff to 224.0.0.25 | MSNIP and RGMP: no `igmp` field | | |
| others | none | none | 2 |

A message with fewer bytes is malformed (`_ws.malformed`), one that the capture cut is short (`_ws.short`). If it is both, the first field
that is not there decides: it is short if the message has that field. The fields end at byte 2, 4 and 8 (and 12, 20 for version 0; 12, 16, 20, 21
and 24 for a traceroute; 2, 4, 6 and 8 for a v3 report, then 1, 4 and 8 in each record), and each source is one.
`oxishark` names the five other protocols in
`-z io,phs`, and does not read them: it has no such mark for theirs. IGMP is read behind IPv6 too.

- Inside the quote of an ICMP or ICMPv6 error (#1112) the header is read the same way: the
  check value (`ah.icv`) and the protocol behind it (UDP here) are shown, and the quote counts as
  cut (`_ws.short`) until the whole header and what the protocol behind it needs are captured
  (`ah_chain.py`, frames with an error message; 4.0.17 to 4.6.10 alike).

### IGMPv3 group records (#555)

On 4.2.2 a type 0x22 report with a record count at bytes 6 and 7 gives one
`igmp.maddr` per group record, in order, so a report with two records prints
`224.1.1.1|224.1.1.2` with `-E occurrence=a -E aggregator='|'`. Each record
has an 8-byte header (type, auxiliary length in words, source count, group
address) followed by the sources and the auxiliary data. A record counts
once its four address bytes are captured, and a count larger than the
records present stops at the last captured one. `tools/oracle/igmp.py`
covers every capture cut of five synthetic reports.

## UDP DNS hierarchy (#275)

With 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, run
`python3 tools/oracle/dns_hierarchy.py` for per-frame `-z io,phs` tables.
DNS, mDNS and LLMNR first appear with four captured bytes. A two-byte
snapshot of a twelve-byte header ends at `udp:_ws.short`. A complete
two-byte datagram ends at `udp:_ws.malformed`.

A nonempty IN A answer reads four bytes even with RDLENGTH 3. AAAA
reads sixteen. A TXT string can exceed the entire reported message.
These overruns give `dns:_ws.malformed` even in a short capture. In
4.0 and 4.2 a cut across the declared record data can throw first.
Uncaptured trailing data gives `_ws.short`. Opcode 6 with just twelve
bytes gives `_ws.malformed`, as does a record name starting with 0x4d
even when the snapshot cuts a later byte.

## DNS quick start (#339)

With TShark 4.6.10, run `-Y dns -T fields -e frame.number -e dns.qry.name`
on either file under `docs/samples/dns_basic.*`. The two rows are frame
1 (`alpha.example`) and frame 3 (`beta.example`). Frame 2 is a UDP
datagram to port 60001. `tools/oracle/first_dns.py` regenerates both
containers and checks the same rows in the CLI and TShark.

## Converting Ethernet pcapng to classic pcap (#47)

On TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, `-F pcap -w -` and
`-F nsecpcap -w -` both emit a 262144-byte snapshot limit even with no
matching frames. A Simple Packet Block gets a zero timestamp. With an
Ethernet and a raw IP interface declared before the first packet, conversion
fails before any bytes are emitted, even with `-Y "frame.number == 1"`.
See `from_pcapng` in `tools/oracle/save.py`.

### Compression of saved captures (#47)

With `-nr docs/samples/dns_basic.pcap -w copy.pcapng.gz`, versions
4.4.19 and 4.6.10 write gzip (1f 8b). A lowercase `.lz4` selects
an LZ4 frame (04 22 4d 18). Neither `.GZ` nor `.gzip` selects gzip.
An explicit `--compress` wins over the suffix, including `none`.
With `-w -`, both gzip and LZ4 are available explicitly. A `.zst`
destination or `--compress zstd` is rejected. Invalid codec names
such as `gz` print a diagnostic and can return zero without writing a
file. OxiShark returns an error for these.

4.0.17, 4.2.2 and 4.2.6 leave offline captures uncompressed with
either suffix and even with `--compress gzip`. They reject
`--compress lz4`. See `compressed_output` in `tools/oracle/save.py`
for cross-reader checks of filtered captures.

### Saving names learned from DNS (#47)

With `-N nd -W n -w saved.pcapng -Tfields -eip.host -eipv6.host`, the
last learned DNS owner of each encountered address is saved, even if the
address occurs only before the answer. An answer for an address absent
from packet endpoints creates no record. `-Y frame.number>22` on the
22-frame dual-stack fixture still writes names for both families, while
`-c2` stops at the first answer. With only `-eframe.number`, 4.0.17,
4.2.2 and 4.2.6 keep both families, while 4.4.19 and 4.6.10 keep IPv6
only. With `-N d` alone the same selections write no names. See
`dns_names` in `tools/oracle/save.py`.

### Saving names from a hosts file (#47)

With `-N n -H hosts -W n -w saved.pcapng -Tfields -eip.host -eipv6.host`
on the dual-stack fixture in `tools/oracle/save.py`, 4.0.17, 4.4.19 and
4.6.10 save IPv4 and IPv6 records for addresses encountered in the capture.
An unused hosts entry is absent. The 4.2 profiles ignore the host file.
Selecting only `frame.number` on 4.4 and 4.6 leaves only IPv6 records.
Selecting `ip.src` and filtering to frame 1 includes names from later
frames too. With no fields or display filter the name block is absent.
Record order varies, so compare sorted name records and packet readback.

### Filtered pcapng to pcapng (#47)

`copy_pcapng` in `tools/oracle/save.py` uses two named interfaces with
different resolutions and packet comments. With `-n -r - -w -` and
`-Y 'frame.number != 2'`, TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and
4.6.10 retain both interfaces and omit the middle packet and its
comment. An empty selection retains both interfaces. On this little-endian
host, TShark rewrites big-endian input as little-endian. OxiShark preserves
the input byte order. Compare little-endian blocks after the producer-specific
section header and read both outputs back with TShark for interface name,
epoch time and comment.

For multiple input sections with two interfaces each, the output of
`-nr- -w-` on 4.4.19 and 4.6.10 uses a single section with consecutive
interface IDs. With `-Y 'frame.section_number == 3'`, reading the result
shows IDs 4 and 5 in section 1. The original interface names and times
survive. `--capture-comment multi` adds one comment. For two sections,
4.0.17, 4.2.2 and 4.2.6 instead produce IDs 0, 1, 0, 1 in a single section
(#426). The CLI rejects this case on those profiles. See `multi_section`
in `tools/oracle/save.py` for tests in both byte orders.

### Raw IP and Linux cooked pcapng input

On the same releases, convert the synthetic `rawip_101`, `rawip_228`,
`rawip_229`, `sll` and `sll2` pcaps to pcapng with OxiShark, then run
`tshark -n -r - -F pcap -w -` with and without `-Y "frame.number == 2"`.
The output keeps link types 101, 228, 229, 113 and 276 respectively,
with the same 262144-byte snapshot limit. This also holds for
`-F nsecpcap`. See `pcapng_links` in the same script.

## Saving interface statistics (#47)

With `-nr- -w-`, TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10
write initial ISBs after the selected packets. Three initial ISBs for
interfaces 1, 1, 0 become 0, 1, 1 with each interface's input order
preserved. The original received count of 120 survives both `-c1`
and an empty selection. See `copy_statistics` in `tools/oracle/save.py`.
Moving the blocks after the first packet removes them from TShark
output, and OxiShark leaves them out too (#773).

## Other blocks in a pcapng copy (#773)

Observed with `tshark -n -r in.pcapng -w out.pcapng` 4.2.2, from a file
and from a pipe, with and without `-Y`, `-c` and `-F pcap`, on files
built block by block (random orders of the blocks below, whole and cut),
a loopback capture by `dumpcap -c 4`, and `editcap --inject-secrets
tls,keys.log`. 4.4.7 and 4.6.4 agree except where noted. `tools/oracle/copy_blocks.py`
compares a seeded set of such files.

- `dumpcap` writes an Interface Statistics Block after the last packet.
  It is absent from the copy. A statistics block is kept only when no
  packet, selected or not, comes between the description of its interface
  and the block: those before the first packet, and those that directly
  follow an interface described later. For example interface 0, packet,
  interface 1, statistics of 1, statistics of 0, packet keeps only the
  statistics of 1. The kept ones go to the end in interface order. Their
  comments and custom options (2988, 2989) are kept. Statistics of an
  interface that is not described (yet) are dropped.
- Decryption Secrets Blocks are kept wherever they are, with every
  selection, even when it is empty: **the copy still holds the keys**.
  Their contents and type are unchanged, their options are dropped.
- Name Resolution Blocks are kept in the same way, also with `-n` and
  without `-W n`. TShark reverses the order of the records and writes one
  record per name; OxiShark copies the block unchanged. Names added by
  `-W n` follow at the end, before the statistics.
- Interface Description Blocks between packets are kept in place.
- What was read since the last written packet is written before the next
  one, or at the end: first the interfaces, then the secrets, then the
  names, each in file order. So a file that begins with secrets, then an
  interface, is saved with the interface first. With `-c 1` nothing after
  the first packet is read or kept.
- Blocks of unknown types (0, 7, 8, 11, 12, 0x80000001 and 140 others
  tried) are dropped without a message.
  4.6.4 writes them, less the last four bytes of each (type 0x80000001
  tried); OxiShark drops them on every profile.
- A capture that is cut, with no selected packet: 4.6.4 leaves an empty
  output file (seen on a pipe with `-Y 'frame.number == 0'`), 4.2.2 and
  4.4.7 one without packets, as OxiShark does on every profile.
- Custom Blocks (0xbad, 0x40000bad), systemd journal entries (9) and
  system calls (0x204, 0x216, 0x221) are records with a frame number of
  their own, subject to `-Y` and `-c`. `-w` copies them except 0x40000bad,
  `-F pcap` fails at the first one with status 2. OxiShark has no such
  rows, so it refuses them with an error on a pcapng copy and leaves them
  out of a conversion.
- `-F pcap` and `-F nsecpcap` drop everything but the packets, also when
  secrets or names come before the first interface. All interfaces
  described before the first packet must share a link type.

- A section without interfaces and packets is copied, with its secrets
  and names.

An input that is cut or damaged after the first packet leaves an output
file with everything read before the damage, complete with the names,
secrets and statistics, and exit status 2. Only the interfaces described
after the last packet read, and their statistics, are missing from it.
When the first packet itself is cut (at least its type and length are
there) the file is created and has no interface at all. When the damage is
before the first packet the status is 3 and no file is created. OxiShark
does the same, with status 2 before the first packet, and the status of its
other commands for a cut capture after it. One to eleven stray bytes at the
end count as such a cut, also without `-w` (`tshark -r` exits with 2 after
the rows, or with 3 when there is no packet).

Known differences: Simple and obsolete Packet Blocks, which TShark rewrites
as Enhanced ones, are refused. So is a packet in a section without
interfaces, before a file is created; TShark leaves a file with just a
section header. TShark writes interface and packet options anew: it drops
the unknown ones, and rounds times with a resolution that is a power of two
(1/1024 s: one unit less at times). OxiShark copies these blocks unchanged.
TShark stops at blocks whose two lengths differ, or with an option that
does not fit, everywhere; OxiShark checks this only for the blocks that it
copies, and the options only in names and statistics.

## Short Custom Blocks (#55)

For both 0x00000bad and 0x40000bad, a total length of 12 leaves no
room for the four-byte private enterprise number. With `-nr- -Tfields
-eframe.number -eframe.time_epoch`, TShark reports a CB error and
retains only packets before the block. Even before the first packet this is a read error,
with status 2 through 4.4 and 14 on 4.6. See `short_custom_blocks` in `tools/oracle/isb.py`.
A valid 24-byte block with enterprise number 32473 and eight data
bytes produces a numbered row of length 8. Its timestamp is empty
on 4.0.17 and can repeat the previous packet time on 4.6.10 (#541).

## Interface Statistics Blocks (#55)

An ISB option must fit inside the body.
For instance, option 4 declaring eight bytes with only four available
stops decoding. Declaring four bytes instead is accepted. An unknown
option after a padded one-byte comment is also checked. A complete
end marker stops the walk before any trailing bytes, but a type-zero
option claiming more bytes than remain still fails.

For pcapng block type 5, TShark rejects a body of 0, 4 or 8 bytes.
The minimum body is the four-byte interface ID and two timestamp words.
A valid block with an optional received-packet count does not change
frame numbers or timestamps. With `-nr - -Tfields -eframe.number`, a
short block before the first packet exits 2 on 4.0.17 and 3 on 4.2.2,
4.2.6, 4.4.19 and 4.6.10. After a packet, earlier rows survive and the
exit status is 2 through 4.4.19 and 14 on 4.6.10. See
`tools/oracle/isb.py` for both byte orders.

## Modified pcap output (#47)

With `-nr docs/samples/dns_basic.pcap -F modpcap -w -` the first four
bytes are `34 cd b2 a1`. The first packet starts at offset 48 instead
of 40. Each record has eight zero bytes after the original length,
before the Ethernet bytes. A fraction of 123456789 ns becomes 123456
microseconds. See `modified_pcap` in `tools/oracle/save.py` for exact
output and readback from a seekable file.

On the same Ethernet capture, `-F rh6_1pcap` starts with `d4 c3 b2 a1`.
The first packet starts at offset 48 after eight extra zero bytes.
With `-Yipv6`, the file has 140 bytes.
The comparison also covers empty selections and nanosecond inputs.

### SuSE 6.3 modified pcap: record padding variability (#545)

OxiShark does not currently support `-F suse6_3pcap`. The following
are previously recorded binary observations on the same 297-byte
Ethernet fixture, `docs/samples/dns_basic.pcap` (SHA-256
`79d6d055da8d3bae6542981393ad2292b5f104611ab30cb496ed87e5e6f93227`).
Five independent runs per reference version used:

```sh
for n in 1 2 3 4 5; do
  tshark -nr- -F suse6_3pcap -w - <docs/samples/dns_basic.pcap >"$n.pcap"
done
```

- [TShark 4.2.2 (Ubuntu Noble 4.2.2-1.1build3)](https://github.com/vchernoy/oxishark/issues/545#issuecomment-8208019086):
  five distinct 333-byte outputs. Only zero-based absolute offsets
  49–51, 150–152 and 238–240 varied between runs. The three bytes
  were the same across records within each run.
- [TShark 4.4.19 (Debian)](https://github.com/vchernoy/oxishark/issues/545#issuecomment-8127237819):
  all five 333-byte outputs were identical (SHA-256
  `d9819563ef89b121fa890d716b9a9e2ef83b1defc83dc92762b315c26cdc2ca8`).
  All twelve added record-header bytes were zero.

Both versions used magic `34 cd b2 a1`, the unchanged remainder
of the 24-byte global header, 28-byte record headers and unchanged
packet bytes. The first 16 bytes of each record header were identical
to classic pcap, followed by nine zero bytes and then the three
bytes described above. Seekable readback returned frame numbers
1/2/3, epoch seconds 1700000000/1700000001/1700000002 and captured
lengths 73/60/92. For 4.4.19, reading these same outputs from
nonseekable stdin failed with exit 3. The classic pcap controls
were byte-identical to the input.

The [public libpcap file format documentation](https://wiki.wireshark.org/Development/LibpcapFileFormat#modified-pcap)
describes the SuSE 6.3 record header. Relative to the start of the
record, offsets 16–19 are the interface index, 20–21 the protocol,
22 the packet type, 23–24 two CPU fields (whose meaning is not
specified there), and **25–27 padding**. The varying offsets in
the 4.2.2 observation are precisely these padding positions.

For a future oracle for this specific 4.2.2 Ethernet case, first
validate the entire global header and walk both files independently
using the 28-byte record header and captured length, checking
bounds and exact end of file. Compare all bytes except record-relative
offsets 25–27, including the complete global header, the first
25 bytes of every record header and every payload byte. Require
matching record boundaries and successful seekable readback.
Keep strict byte comparison for deterministic formats and for the
observed 4.4.19 case. The shared modified-pcap magic alone does not
identify the SuSE variant; do not apply this exception to other
formats or infer the values of the CPU fields or behavior on other
link types. Additional cases need independent reference observations
before extending the rule. This is a proposed comparison rule,
not an implemented oracle or exporter.

## Reading modified pcap and Red Hat 6.1 pcap (#629)

Observed with `tshark -r`, `capinfos -t` and `-T fields -e frame.len`
on 4.2.2 and 4.6.10, with files built byte by byte. Only the cases
that agree on both versions are compared by the oracle; on 4.2.2 a Red
Hat file with version 2.1 is read like version 2.4, and a single record
with a captured length above the original one is read as plain pcap,
which 4.6.10 does not do (it reads Red Hat 6.1 there, and reads the
version 2.1 file as plain pcap).

- Magic `a1b2cd34` (either byte order) is "Modified tcpdump - pcap":
  the 24-byte global header of classic pcap, then records with eight
  extra bytes after the 16-byte record header. The version field (2.4 or
  2.1), the link type (0, 1, 101) and the content of the eight bytes do
  not change the result.
- Red Hat 6.1 files carry the plain magic `a1b2c3d4` and the same global
  header as plain pcap (`-F rh6_1pcap` writes version 2.4); capinfos
  reports "RedHat 6.1 tcpdump - pcap". There is no field to tell it
  apart, so the records decide. Files with one, two or three such records
  are read as Red Hat 6.1. The same
  records without the extra bytes stay "Wireshark/tcpdump/... - pcap",
  as do plain files with 8 or 20 trailing bytes after two records, and a
  file with a header only. A record whose captured length is above its
  original length (with eight extra bytes) is read as plain pcap and
  ends with "cut short in the middle of a packet".
- A cut file keeps the earlier frames and ends with the same message.
- Snoop records with a captured length above the original length are read
  as they are (`frame.len` is the original length, `frame.cap_len` the
  captured one).

### Classic pcap: header versions and large records (#859, #668)

Observed with `tshark -r FILE -T fields -e frame.cap_len -e frame.len` on
4.2.2, with files built byte by byte (plain magic, one to three records):

- Header version 2.0, 2.1, 2.2 and every 543.x (minor 0 to 4 tried): the
  captured and the original length of each record header change places, so
  a record with header lengths 36 and 60 is read as 60 captured bytes
  (`60 36`, then "cut short" when the data holds only 36), and one with 60
  and 40 as 40 captured and 60 original, the 20 bytes left over being read
  as a further record header.
- Version 2.3: the same swap, but only when the captured length is above
  the original one; 36 and 60 are read as they are.
- Versions 2.4 and above, 3.0, 542.0, 544.0 and 65535.0 are read as they
  are. Versions 0.x and 1.x are refused ("contains record data that TShark
  doesn't support", exit 3).
- Nano-second (`a1b23c4d`), modified (`a1b2cd34`) and Red Hat 6.1 files
  also swap for these versions (checked for 2.2 and 2.3, with garbage
  after the first swapped record that oxishark does not reproduce).
- A record with a captured length above 262144 ends the file with "pcap:
  File has 262145-byte packet, bigger than maximum of 262144" (exit 2,
  earlier records are printed). 262144 itself is read. The limit is the
  same for the nano-second and modified magics.
- Snoop output of a record whose pcap fraction is 1,000,000 microseconds or
  more (the input 10 s, 4294967 us): tshark 4.2.2 writes the seconds and a
  zero fraction; for fractions between 1,000,000 and 2,147,483 it copies
  the invalid value, and above that it writes values that depend on a
  32-bit overflow. oxishark writes a zero fraction for every value of
  1,000,000 or more so that the snoop file stays readable.

### pcapng: two block lengths that differ (#858)

Observed with `tshark -r FILE -T fields -e frame.len` on 4.2.2, changing
the trailing length of one block of a file with a section header, one
interface and two enhanced packets (any block type gives the same message):

- The read stops at that block with "The file appears to be damaged or
  corrupt. (pcapng: total block lengths (first 68 and second 100) don't
  match)"; the packets before it are printed.
- Exit status 3 when the block is metadata (section header, interface
  description, name resolution, statistics, an unknown type) and no packet
  was read before it; 2 for a packet block (also the first one), a custom
  block, and any block after the first packet.

### Two passes over a damaged file (#1106)

Observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10 with pcap, pcapng and gzip files
that end inside a record or have a record of 900,000,000 bytes:

- With `-2` the packets before the damage are printed, then the same message
  and exit status as without it follow. It does not matter whether `-R` or
  `-Y` keeps any packet.
- `-c N` with a packet in front of the damage ends the reading there: no
  message, status 0.
- Up to 4.4 an impossible length in the second or third record of a pcap file
  gives three rows with wrong times, with and without `-2`: tshark takes the
  file for another pcap variant. 4.6.10 prints the one or two good packets.
  oxishark does that for every release.

### pcapng: options that do not fit, and cuts before the first packet (#858, #919)

Observed on 4.2.2 and 4.6.10 (4.6.10 exits with 14 where 4.2.2 exits with
2); `tools/oracle/reader_faults.py` compares them. The exit codes for 4.4
(assumed like 4.2) and 4.0 (assumed 2 for opening errors) are not observed.

- An option whose length, padded to 4 bytes, does not fit in the rest of
  its block ends the read with "pcapng: Not enough data to handle option of
  length N". It is checked in section header, interface description, name
  resolution (after the records), statistics and packet blocks (the packet
  itself is not delivered); custom blocks are not checked. An option with
  code 0 and length 0 ends the list, so what follows it is not checked; code
  0 with a length is an ordinary option.
- The exit status follows the block: 3 for a metadata block before the
  first packet, 2 for a packet block and for any block after a packet.
- A file cut before its first packet exits 3 ("cut short in the middle of
  a packet or other data") when the cut is in a metadata block or in a block
  header of fewer than 8 bytes, and 2 ("in the middle of a packet") when
  the complete block header of a packet block was read; after a packet it
  is always 2.
- A classic pcap with major version 0 or 1 (any minor, any of the three
  magics) is refused: "pcap: major version N unsupported", exit 3.

### How 4.2.2 tells Red Hat 6.1 from plain pcap (#761)

Found by changing one field at a time in files with the plain magic and
version 2.4, and reading the format from `captype FILE` (30,000 generated
files; then the rows of `tshark -r FILE -T fields -e frame.cap_len` for
1,000 of them):

- Only the first three records matter. With twelve sound Red Hat records,
  damage in record 1, 2 or 3 gives plain pcap, damage in record 4 or
  later does not change the result.
- A record is unsound when its fraction is 1,000,000 or more, its captured
  length is above the original one, above the snapshot length of the file
  header or above 262144, or its original length is above 134217728
  (2^27); also when the file ends inside it. The time itself (zero,
  backwards, a jump of years), the byte order, the link type and the
  content of the extra bytes do not matter.
- When all of the first three records (or all up to a clean end of file)
  are sound as plain pcap, the file is plain pcap. Otherwise it is Red Hat
  6.1 when they are all sound with the eight extra bytes. When neither
  fits, the layout with fewer of the above faults in its first unsound
  record wins and a tie is plain pcap: a Red Hat file cut inside its third
  record is still read as one, a file cut inside its second is not. This
  predicts 29,981 of the 30,000 files; the 19 others are unsound both ways
  and read as Red Hat 6.1 by tshark.
- So a file with one sound record followed by eight stray bytes is read as
  Red Hat 6.1: the first eight bytes of the packet are taken for the
  extra ones.
- Two sound plain records are not enough for plain pcap: four Red Hat
  records of 44 bytes that end in zeros, at 1, 2, 3 and 4 seconds, have
  them by chance and are read as Red Hat 6.1.
- **On a pipe nothing is recognised**: `cat rh.pcap | tshark -r -` and a
  named pipe read a Red Hat 6.1 file as plain pcap (a first record with
  the extra bytes at its start, then garbage and exit status 2), also when
  it is compressed. `tshark -r - < rh.pcap` reads it properly. A pipe with one complete
  record prints it at once, without waiting for the next one. `modpcap` on
  a pipe is refused ("that type of pcap file can't be read from a pipe").
- With a version below 2.4, a captured length above the original one is
  not a fault.

The 16 bytes of the first record header are the same in both layouts, so
a fault there never tells them apart (#886). Red Hat records of 60 bytes,
read with `captype` and `tshark -r FILE -T fields -e frame.cap_len -e
frame.len`:

| first unsound value | 4.2.2, 4.4.7 | 4.6.4 |
| --- | --- | --- |
| none, original length up to 2^27 | Red Hat 6.1, also for a single record or with the time 0 | same |
| original length 2^27 + 1 in record 1 | pcap: record 1, then "bigger than maximum of 262144" | Red Hat 6.1, all records |
| original length 2^27 + 1 in record 2 | Red Hat 6.1 | same |
| snapshot length 0 or 59 in the file header | pcap, as above | Red Hat 6.1, all records |
| snapshot length 60 or 0xffffffff | Red Hat 6.1 | same |

4.4.7 agrees with 4.2.2 on 10,000 generated files. 4.6.4 differs on 7 of
100: it seems to add up the faults of all three records, not only those
of the first unsound one, and to take Red Hat 6.1 when it has fewer.
That predicts 97.6% of 20,000 generated files; the rest is not explained,
so oxishark does not follow 4.6.4 here.

A plain pcap can be taken for Red Hat 6.1 too, on all three releases and
in oxishark: a first record with no data, then one with 134 captured bytes
of 43 (unsound as plain pcap) reads as Red Hat 6.1 when the bytes of its
header also make sound records eight bytes later.

`-w` of a classic pcap whose snapshot length is 0 writes 262144 in its
place (`-F pcap`, `nsecpcap`, `modpcap`, `rh6_1pcap` and `pcapng`), and
keeps any other value (observed: 20, 262144, 0xffffffff), on 4.2.2, 4.4.7
and 4.6.4.

oxishark follows the rules of 4.2.2 in regular files, except the version, on
every profile. On a pipe it reads plain pcap record by record like tshark;
`modpcap` has a magic of its own and is read there too. Library callers
get the file rules from `CaptureReader::new` and `ChunkParser::new`,
which wait for up to three records before they return the first one, and
the pipe rules from `sequential`. See `extended_pcap_readback` in
`tools/oracle/save.py`.

Known differences: tshark has more layouts of the same magic. Damaged
plain files (for example two records followed by 16 bytes of 0xff) and Red
Hat files cut in their second record can be "Nokia tcpdump - pcap" for
tshark, with four extra bytes per record; oxishark reads them as plain
pcap. 4.6.10 is known to differ on damaged
files (see above), so the oracle compares those on 4.2 only.

## Ethernet snoop output (#47)

With `-F snoop -w -`, TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10
write RFC 1761 version 2, network type 4, with zero dropped packets for
classic Ethernet pcap input. The timestamp fraction 123456789 ns becomes
123456 microseconds. Captured lengths 61 through 64 produce 88-byte
records with 3, 2, 1 and 0 zero padding bytes. A zero-length capture
still produces a 24-byte record. Converting this snoop file back to
pcap, nsecpcap or pcapng uses a snapshot length of 262144.

For Ethernet pcapng input, `-F snoop -w -` writes a 16-byte header
even when a filter excludes every packet. The records follow input
order across little- and big-endian sections. The test includes Simple,
Enhanced and obsolete Packet Blocks and compares timestamps, captured
lengths and source addresses after reading each output with the other
program. See
`tools/oracle/save.py` for the byte comparisons and filtered read-back.

## PDML and hex dump options (#61)

On all five releases, `-V`, `-P` and `-O` with a comma-separated list,
an unregistered name or repeated values preserve the selected PDML
tree. The options `-x`, `--hexdump frames` and `--hexdump noascii`
before or after `-Tpdml` exit 1 and produce no XML. See
`tools/oracle/pdml.py`. In a plain dump, `--hexdump help` lists
`time` and `notime` on 4.6.10, where the last of those switches wins.
The earlier four versions reject both with exit code 1.
See `tools/oracle/hex_dump.py`.

## Selected fields in PDML (#61)

With `TZ=UTC`, TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 give
the same packet structure on `-n -r - -Tpdml -eudp.port -eframe.number`.
General information precedes the selected fields. Number and length
values are hexadecimal without a prefix. Sizes use captured length,
including when the original length is larger. Each occurrence has its
own element. A duplicate selector keeps its last position. See
`tools/oracle/pdml.py` for XML comparisons with the producer name and
generation time checked separately, including metacharacters in DNS names.

Text in PDML attributes and PSML cells (#1506, `tools/oracle/xml_text.py`; the same releases and 4.6.4):
`&`, `<`, `>` and `"` are written as entities and `'` as `&#x27;`. Tabs and line ends stay as they
are. The other control characters and 0x7f read `\x1` to `\x1f` and `\x7f`, in hex without leading
zeros. U+FFFE and U+FFFF are written as they are, which no XML reader takes; here they become U+FFFD.

UDP Decode As also applies before PDML field selection and display filtering.
For example, `-d udp.port==60000:1001,mdns -Y mdns -j frame -edns.qry.name`
retains the query name on matching packets. With overlapping rules the
last assignment to a port wins, including a final `data` override.
See `decode_cases()` in the same script for IPv4 and IPv6 examples.

On `corpus/synthetic/dns_basic.pcap` with `-Tpdml -eip.src`, adding
`-j tcp` or `-J "ip.src udp"` retains the selected column. With
`-j frame -J dns`, 4.0.17 warns that the second filter overwrites
the first, while later releases are silent. With `-j no_such_layer`,
4.0.17 still prints the tree and exits successfully. The other four
versions report an invalid field, return 1 and write no XML.

## Explicit capture readers (#60)

Run `tshark -nr - -X 'read_format:Wireshark/... - pcapng' -Tfields -eframe.number -eframe.len < docs/samples/dns_basic.pcap`.
TShark 4.0.17 exits 2, and 4.2.2, 4.2.6, 4.4.19 and 4.6.10 exit 3.
The diagnostic rejects the input and stdout is empty. Empty input with
a reader selected gives the same status. The short name `pcap` exits 1.
The diagnostic for an invalid name lists the full names.

`tools/oracle/read_format.py` pairs the pcap, pcapng and snoop reader
names with all three input types. With matching input the selected rows
also agree on gzip streams. Repeating the option with another reader
keeps the first choice. OxiShark checks the detected format within its
existing reader subset. It does not reproduce the full reader list.

## Ethernet snoop input (#55)

`python3 tools/oracle/snoop.py` generates RFC 1761 version 2 in network
byte order, with network type 4. TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and
4.6.10 give the same field rows as the reader, including `-Y dns` and the
Ethernet frames taken from `dns_basic.pcap`. The first six records have
wire length 60 and captured lengths 60, 59, 58, 57, 1 and 0. The drop count
does not affect frame numbering. The dumps exclude padding even when its
bytes are nonzero. On 4.6.10 the epoch preamble for the second record is
`1700000001.111111`. Cutting the input at byte count 183, just before the
second record's final padding byte, leaves only the first frame and a
short-read diagnostic on 4.6.10.

## SSDP and the UDP hierarchy (#272)

With fresh port pairs, `tools/oracle/ssdp.py` compares `-q -z io,phs,frame.number==N`
on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10. Binary messages and unrecognized
lines on UDP port 1900 stop at UDP. A request, response or header line adds
`ssdp`. The HTTP/2 preface produces `http2` instead. A final incomplete header
name after a request line adds `_ws.malformed` on a short datagram or
`_ws.short` on a snapshot cut, unless a line before it is no header: there the
headers end. A snapshot with fewer than two bytes of a
20-byte binary payload also gives `_ws.short` after UDP. See frames 2612
and 2632 of `edge_seed1.pcap` for DNS-shaped payloads on this port.
After a GET or M-SEARCH, later nonempty datagrams on the same address
and port pair in either direction contribute SSDP, even if the tap
filter excludes the initial request (#357). A header alone does not
establish this state. 4.2 and later also remember a response but do
not remember NOTIFY, SUBSCRIBE or UNSUBSCRIBE. 4.0.17 reverses those
last choices (#365). The V40 profile follows 4.0.17.

The hierarchy pass tracks the pairs once per capture, up to
`OXISHARK_MAX_FLOWS` in the CLI and 20,000 in the browser. Exceeding
the bound stops the pass. This state is local to hierarchy statistics.
See `tools/oracle/ssdp.py` for filtered and unfiltered tests on both
address families.

## SSDP conversations (#1327)

Display filters, `-e ssdp`, the packet list and the JSON output follow the
same rule: the conversation table remembers that a UDP conversation had a
message. Seen on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10, equal on all of them unless
noted (`filtered()` in `tools/oracle/ssdp.py`):

- **What starts it.** On 4.0 any request. From 4.2 on a request, but not `NOTIFY`,
  `SUBSCRIBE` or `UNSUBSCRIBE`, with or without `M-` in front, and any first line
  that starts with `HTTP/` or `ICY`. A message counts from the next datagram on, also
  when it is quoted in an ICMP error, and in both directions. A header line alone
  is `ssdp` but starts nothing.
- **What it changes.** A datagram with data that starts no message is `ssdp`, and so
  is one that an ICMP error quotes. One without data is not. The list shows
  `SSDP` and `Continuation`.
- **Malformed.** One CRLF in front of such data has an item when a printable byte
  follows, and at least two bytes in all or a cut behind the first.
- **Cut by the capture.** With nothing, one byte or only a CRLF captured the frame is
  `_ws.short` without `ssdp`, and so is a first line that ends in CR (not on 4.0).
  One byte behind the CRLF is `ssdp`, and when it is printable malformed, too, and
  from 22 bytes of payload on also short.
- **First line.** On 4.0 any line with a colon that starts with printable ASCII is a
  header line (`:` or `a b: c`), also on TCP. Later releases want a name of the
  characters that HTTP allows there.

Not done: tshark hands data behind an HTTP/2 preface on this port to HTTP/2.

## NTP flags (#292)

`python3 tools/oracle/ntp.py` compares the flags of 1,224 Ethernet frames on TShark
4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10. Each version exposes
`ntp.flags` as two hexadecimal digits with a `0x` prefix. Bits 3 through
5 give the version and the low three bits give the mode. The high two
bits give `ntp.flags.li` except in private mode (7), where the field
is absent. One captured payload byte suffices. No payload byte gives no
`ntp` match. Both directions on UDP 123 match, unless a lower port
such as 53 takes precedence. The oracle checks both IP versions, every
first byte, actual short messages and snapshot cuts.

For UDP `-q -z io,phs,frame.number==N` on the same releases (#274), the
first captured payload octet adds `ntp` to the chain. Messages shorter
than the fixed header add `_ws.malformed` (where the capture cut one, see
"The chain of single frames" above). A capture cut inside a complete
header adds `_ws.short`, without an `ntp` node when no payload byte was
captured. With zero-filled bodies the minimum header sizes observed are
48 bytes in modes 0–5, 12 in control mode (6) and 4 in private mode (7).
See `hierarchy` in `tools/oracle/ntp.py`. With mode 3, a tail of one
to three reported bytes does not need to be captured. A tail of four
or more bytes in the test needs to be fully captured.

Control and private messages have to be as long as they announce
(#1369), or they are `_ws.malformed`; one that the capture cut is
`_ws.short`. The rules are in `crates/oxishark-core/src/ntp.rs`, found
with every length and random contents on 4.0.17, 4.2.2, 4.4.19, 4.6.4
and 4.6.10. `lengths` in `tools/oracle/ntp.py` compares 20,000 messages.

- Control operations 7 to 12 need the 12 bytes of the header and the
  counted data. 0, 6 and 13 to 31 need the header only.
- Operation 1 without an association is a list of pairs, and the count is
  rounded down to a multiple of 4. Up to 4.6.9 a count that is no such
  multiple is malformed whatever the length.
- Operations 2 to 5, and 1 with an association, are read as a text like
  `stratum=2, refid="GPS"`. It is read up to an item that begins with no
  name, so a text that ends early is fine if such an item comes before
  the end. Quotes hide commas.
- Behind the data, an authenticator is looked for at the next multiple of
  eight: in every request, and in responses with data to operations 8 to
  12. With 20 or 24 bytes reported at that offset, a capture ending before
  the end of the authenticator is short. For other positive lengths,
  capturing the padding is enough on 4.4.19. The other releases also need
  the next byte, 4.6 only in the hierarchy: there `-Y _ws.short` does not
  match a capture that ends just before that byte, and we show it. No
  signatures are verified.
- A private message has 4 bytes, and 8 with implementation 3. That one has
  items. Each needs the announced size and the size that belongs to its
  request code, for example 72 bytes for code 42 if it is about IPv6 and
  40 if not. A request with the authentication bit is at least 196 bytes
  long.
- Code 7 with an item size below 19 is always malformed.
- Open: a private message that is cut on the wire and by the capture can
  be short here and malformed in tshark, or the other way round.

As a separate local check, exchange two 48-byte datagrams between UDP
loopback sockets on ephemeral ports. Use first bytes 0x23 and 0x24 and
zero the remaining bytes except for stratum 1 in the reply. Wrap the
received payloads with `packet` from the same script, using 42000 and
123 as client and server ports. All five versions give leap indicator 0,
version 4 and modes 3 then 4. Adding `-e ntp.stratum` gives 0 then 1.

For #382, all five releases report the second octet as an unsigned
decimal stratum for modes 0 through 5, even on a two-byte datagram.
Control and private modes omit it. The field is absent if the snapshot
ends after the flags. `tools/oracle/ntp.py` checks all 256 values and
selection by presence, equality and the secondary reference range.
`-G values` gives five ranges, including reserved values 17 through 255.

For #397, request `-T fields -e ntp.ppoll -e ntp.precision` on the same
messages. Modes 0 through 5 add the fields at three and four captured
payload bytes respectively, including short datagrams. With octets ff
and 80, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 print -1 and -128. Their
`-G fields` reports FT_INT8 for each. 4.0.17 reports FT_UINT8 and
prints 255 and 128 instead (#398). With `OXISHARK_COMPAT=4.0`, both
operands use the unsigned field type. `-Y 'ntp.ppoll == 255'` and
`-Y 'ntp.precision >= 128'` both select this packet. The signed releases reject
`-Y 'ntp.precision == -128'` with exit 4 and a maximum of 127 for
the magnitude. `-Y 'ntp.precision < -127'` selects that same octet.
See `tools/oracle/ntp.py` for the value sweep on IPv4 and IPv6.

The separate detection corpus also needs flags for the bytes already
present in a single TCP segment on port 123. Reproduce with
`tshark -nr corpus/detect/detect_seed1.pcap -o tcp.desegment_tcp_streams:FALSE
-Y "frame.number == 85" -T fields -e tcp.port -e ntp.flags -e tcp.payload`.
On 4.6.10 the ports are 123 and 41978. The payload begins with 47 hex
and the flags are `0x47`. The eight single-segment controls in the script
cover port 123 in both directions, with lower ports 53 and 80 as controls.
No TCP reassembly is required.

### Section and interface columns (#55)

On TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, run
`python3 tools/oracle/record_fields.py` with the release CLI built.
The fixture concatenates little- and big-endian sections, each with two
interfaces. For Enhanced, obsolete and Simple Packet Blocks followed
by Simple, Enhanced and obsolete blocks, `-T fields -e frame.section_number
-e frame.interface_id` gives pairs (1,0), (1,1), (1,0), (2,0), (2,1),
(2,0). Filtering out the first section keeps the second section numbered
2. Classic pcap and Ethernet snoop give empty columns and omit the selected
keys in JSON. The glossary lists both unsigned decimal fields after
`frame.cap_len` among the supported frame fields.

On the same profiles, `-Y "frame.interface_id == 0"` selects frames 1, 3,
4 and 6 of the two-section file and none of the classic pcap file.
`-Y "frame.section_number == 2 && frame.interface_id == 1"` selects frame 5.

### Frame and link protocol selectors (#123, #77)

`tools/oracle/record_fields.py` exercises `-e frame -e null -e ppp -e sll`
with fields, JSON and EK. On 4.0.17, 4.2.2, 4.2.6 and 4.4.19 the label
begins with `Frame 1: 71 bytes on wire` on the first DNS packet. On
4.6.10 it begins with `Frame 1: Packet, 71 bytes on wire`. Bit counts
wrap at 32 bits. A pcapng frame also lists the interface name and ID.
The link labels are `null`, `ppp`, `Linux cooked capture v1` and
`Linux cooked capture v2` once the corresponding protocol is present.
For frame 24 of `sll2.pcap` (11 bytes captured), 4.6.10 shows `sll`
before `_ws.short` in `-z io,phs` and includes the label. Earlier
releases in the matrix need 12 bytes to enter that layer.
Numbered protocol selectors such as `frame#1` give an empty cell on 4.6.10.

On all five releases, `-T ek -e frame.number` during the first second
of the epoch prints at least four timestamp digits. At 0, 1, 1000,
33000 and 333000 microseconds the strings are `0000`, `0000`,
`0001`, `0033` and `0333`. Untimed Simple Packet Blocks give `0000`.

### Packet comments (#55)

With `tools/oracle/record_fields.py`, `-Tfields -eframe.comment` returns
comments in option order from both Enhanced Packet Blocks and obsolete
Packet Blocks. Empty strings are present. NUL terminates the text. For
`A`, LF, `B`, the 4.0.17 JSON array contains only the original string.
4.2.2, 4.2.6, 4.4.19 and 4.6.10 give `["A","A","B","A\nB"]`.
A trailing LF adds no last empty line. CR before LF remains part of
the preceding line. Fields output escapes tab, LF and CR. Starting with
4.4.19 in this matrix it also doubles literal backslashes.

### Packet flags in pcapng (#55)

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, Enhanced and obsolete
Packet Blocks expose the first four-byte flags option (code 2).
`-T fields -e frame.packet_flags -e frame.packet_flags_direction` shows
both the full word and its low two bits padded to eight hex digits.
The next three, four and seven bits give reception type, FCS length and
reserved bits respectively. The high byte carries eight error flags.
In selected output 4.0 uses 0 and 1 for these flags, later versions use
False and True. A missing option leaves all thirteen columns empty.
See `flag_columns` in `tools/oracle/record_fields.py` for both byte
orders, repeated options, individual bit patterns and absent values.

With `-Y frame.packet_flags_crc_error` a recorded zero word matches,
but a missing flags option does not. Append `== 1` to require the bit
to be set. Both forms work across the change in output spelling.
`frame.packet_flags_direction == 1` matches the masked low bits.
`frame.packet_id > 4294967295` tests the full 64-bit value. The CLI
comparisons in `record_fields.py` also check the reference evaluator.

The five profiles accept the same packet options in statistics filters.
With `packet_statistics()` in `tools/oracle/record_fields.py`, the
`io,stat,0` columns `frame.interface_queue == 0`, `not frame.packet_flags`
and `frame.drop_count == 2` select one packet each. Combining
`-Y 'frame.packet_id == 0'` with `-z conv,udp,frame.packet_flags`
prints one ID but counts all four flagged packets in the conversation.

### Queue, packet ID and drop count (#55)

Use `-Tfields -eframe.interface_queue -eframe.packet_id -eframe.drop_count`
on `packet_columns()` in `tools/oracle/record_fields.py`. In both byte
orders, TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 show the first
values of packet options 6, 5 and 4 in decimal. The maximum queue is
4294967295. ID and drop count reach 18446744073709551615. Zero appears
as `0`. In an obsolete Packet Block the 16-bit drop count 65535 means
absent. A drop count option overrides that header.

### Interface names (#55)

In `tools/oracle/record_fields.py`, the first section has one interface
`wan1`, then the second has `wan2` and `eth0`. With `-Tfields -eframe.interface_name`,
4.0.17, 4.2.2 and 4.2.6 return `wan1`, `wan1`, `wan2`. Their interface
numbers restart at zero, but the names use the file-wide list. On 4.4.19
and 4.6.10 the result is `wan1`, `wan2`, `eth0`. Without if_name or if_description the
value is `unknown` in pcapng and absent in classic pcap and snoop.
A NUL terminates the name. For the bytes 61 ff 62 63, 4.0.17 passes
through ff while the other releases and OxiShark use U+FFFD. Only valid
UTF-8 names are covered by the comparison.

In `description_cases` in `tools/oracle/record_fields.py`, compare
`-Tfields -eframe.interface_name -eframe.interface_description -eframe`
on little- and big-endian interface blocks. All five releases prefer
if_name (option 2), including a present but empty name. With only
if_description (option 3), both columns and the frame label use the
first description. A NUL ends the text. An interface with just a name
has no description field. The same section lookup applies to both.

### Stopping a pipe (#315)

On Linux with TShark 4.6.10, pipe the bytes of
`corpus/synthetic/tcp_http.pcap` into
`tshark -r - -n -l -Tfields -eframe.number -z conv,tcp`. Leave the
writer open and send SIGINT, SIGTERM or SIGHUP after reading row 5.
The child was still running after 400 ms for each signal. Closing the
writer then yielded the 632-byte conversation table and exit status 0.
In a separate SIGINT run the child was still waiting after five seconds.
The OxiShark test requires a prompt stop even if the writer stays idle,
as requested in #315. It compares the complete output to ordinary EOF.

### Following numbered UDP streams (#46)

Observed with TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 via
`python3 tools/oracle/follow_udp.py`. With `-n -q -o ip.defragment:FALSE`,
`-z follow,udp,ascii,0` assigns a number even to an empty UDP datagram.
The first payload sets Node 0. An empty or missing stream prints both
nodes as `:0`. IPv6 addresses have brackets. The reverse direction adds
a tab before the decimal byte count (before the hex digits for raw).
ASCII preserves CR, LF and bytes 32 through 126, replacing the others
with dots. A truncated payload contributes only the captured bytes.
In `pairs()` in `tools/oracle/follow_udp.py`, try
`-nr- -q -z follow,udp,raw,10.0.0.1:60001,10.0.0.2:60002` and reverse
the endpoints. The `Filter:` line is a disjunction in argument order.
Node 0 remains 10.0.0.2, which sends the first nonempty payload.
With `[::1]:60001,[::2]:60002` the filter uses unbracketed IPv6 addresses
and the node labels retain brackets. Mixed address families and zero
or out-of-range ports return 1 on all five releases.

On `corpus/synthetic/ipv4_fragments.pcap` the default UDP follow
payload has 3000 bytes. With `-o ip.defragment:TRUE`, YAML attributes
it to frame 4. FALSE exposes the first fragment on frame 1 instead.
Removing a middle fragment leaves the default stream empty. Reordering,
repeating a middle fragment or delivering the initial fragment last
still yields one chunk on completion. A one-byte cut to the captured
first fragment exposes the shortened first payload. See `fragments()`
in the same script for both directions and repeated IDs.

With the IPv6 captures in `ipv6_cases()`, a Fragment header immediately
after IPv6 pointing to UDP yields one chunk on the frame that closes
the last gap. A missing piece or a one-byte snapshot cut in either
piece leaves the stream empty. An exact repeat of the first piece
does not duplicate the output. The same addresses with IDs 1 and
65537 yield two distinct payloads. An atomic fragment reaches UDP
immediately. The YAML output with `-o ip.defragment:FALSE` still
shows the completed IPv6 datagram.

In `ipv6_cases()`, placing an eight-byte Hop-by-Hop header, a 16-byte
Destination Options header or both kinds before the Fragment header
keeps the same UDP payload offsets. PadN fills the options. Both arrival
orders yield the 35 payload bytes. A capture cut inside the final
options header leaves no usable initial fragment even when IPv6
defragmentation is off.

On all five versions, `-o ipv6.defragment:FALSE -z follow,udp,raw,0`
shows `0001020304050607` from the first fragment of the same datagram.
This also holds if it arrives last or the tail is missing. Repeating
the initial fragment gives two lines. A one-byte snapshot cut to that
fragment leaves seven bytes. A fragment with only the UDP header gives
no output bytes. Atomic fragments keep all 35 payload bytes.

For `-z follow,udp,hex,0`, each direction has its own uppercase hex offset
starting at zero. A new datagram starts a fresh line. Lines hold up to 16
bytes in two groups of eight, with lowercase hex digits and a printable
column (bytes 32 through 126). Every reverse line starts with a tab.
On 4.2.2 a line whose last byte is a space prints one space less in the
printable column, except a line of exactly eight bytes: `ab␠␠` prints `ab␠`,
`aaaaaaa␠` stays `aaaaaaa␠` and fifteen `a` and a space print
`aaaaaaaa aaaaaaa`. This fits a column with a separator after the eighth byte
and one trailing space dropped (the last case of `cases()` in
`tools/oracle/follow_udp.py`; TCP follow does the same).

In all four modes a final `,2` selects the second payload and `,2-4`
includes the fourth. Empty packets and other streams consume no chunk
numbers. Skipping the first three-byte payload leaves the next forward
hex offset at 3. A range beyond the last chunk still prints the peers.
Zero and reversed bounds fail with exit code 1. The observed chunk
numbers use unsigned 32-bit wraparound: `+1`, `4294967297` and
`-4294967295` all select the first payload. Stream IDs start at zero.

With `-z follow,udp,yaml,0` the same versions emit `peers:` then
`packets:` without a separator bar. IPv6 addresses have no brackets.
A missing stream has two blank hosts and zero ports. A packet keeps
its frame number even when an earlier empty datagram contributed no
output. The second DNS packet in `corpus/synthetic/dns_basic.pcap`
prints `1700000000.009999990`, consistent with a floating-point epoch
printed to nine decimal places. The binary scalar wraps at 76 Base64
characters, including a single line for exactly 57 bytes.

### Following TCP streams (#46)

Observed with TShark 4.2.2 (the other releases could not be downloaded in the
sandbox) through `python3 tools/oracle/follow_tcp.py`, which builds each case
from client 10.0.0.1:40000 (initial sequence number 1000) and server
10.0.0.2:80 (5000) and runs `tshark -n -q -r - -z follow,tcp,<mode>,0`. The
header, the hex offsets, ascii lengths, raw lines, YAML and chunk ranges look
as for UDP above, with `Follow: tcp,...` and `tcp.stream eq N` or
`tcp.srcport`/`tcp.dstport` in the filter. Below, `@n` is a segment's
offset in its direction's data (one past the SYN) and "ack n" a server ACK
acknowledging `@n`.

- **Node 0** is the sender of the stream's first packet, with or without
  payload: with a handshake the client; without one, the side whose packet
  comes first ("no handshake, server first", "empty first packet"). A stream
  that exists but carries no payload (handshake only) still prints both nodes;
  a stream number or endpoint pair that matches nothing prints `:0`.
- **Where a direction starts.** Its first packet fixes the expected sequence
  number: one past a SYN, otherwise the packet's own number, even for an empty
  ACK. A server ACK at 1001 before the client sent anything does not do it for
  the client: client data at 1005 then prints at once. Data of a SYN is
  printed (`syndata` from a SYN at 1000, then data at 1008).
- **In order.** Data at the expected number is one chunk. Bytes before it are
  dropped: a retransmission of `AAAA@0` prints nothing, `AABBBB@2` after
  `AAAA@0` prints `BBBB` (also when the overlapping bytes differ: `xxBBBB@2`
  prints `BBBB`), a keep-alive (one byte one below the expected number) prints
  nothing. RST and FIN segments' data is printed.
- **Snapshot cuts.** `AAAAAAAA@0` cut to five bytes prints `AAAAA` and the
  next segment `BBBB@8` follows with no note: the expected number moves past
  the whole segment. A segment that has to wait keeps only its captured bytes:
  `CCCCCC@8` cut to four, then `BBBB@4` prints `BBBB`, `CCCC`, and `DDDD@14`
  then waits for the two bytes that were never captured.
- **Out of order.** `BBBB@4` before `AAAA@0` prints `AAAA`, `BBBB`. Waiting
  segments are printed in sequence order once the hole closes; a fill that
  overlaps a waiting segment prints its own bytes, then the rest of the waiting
  one (`bbbbCC@4` with `CCCC@8` waiting: `bbbbCC`, `CC`); a waiting segment
  that a fill covers is dropped; a waiting segment received twice prints once.
- **Holes.** With `AAAA@0`, `CCCC@8`, `EEEE@16`, nothing more prints until the
  other side acknowledges past the start of a waiting segment: ack 5 and ack 8
  print nothing, ack 9 to ack 16 print the 34-byte chunk
  `[4 bytes missing in capture file]` plus a NUL (ascii shows the NUL as a
  dot), then `CCCC`; ack 17 or more does the same for `EEEE`. Data that
  continues at the new expected number then prints normally (`ZZ@12` after
  ack 12). In YAML the note carries the acknowledging frame's number and
  timestamp `0.000000000`, the data its own frame's. Hex offsets count the
  note's 34 bytes. The acknowledgment number compared is `tcp.ack`: relative
  with the ACK flag, the raw field without it, compared with wraparound against
  the relative sequence number (a packet with no ACK flag and a raw
  acknowledgment of 10 releases `CCCC`, whose relative `tcp.seq` is 9; 9 does
  not; `0x80000005` releases both, `0xFFFFFFF0` neither). A packet with data
  of the other side releases first, then prints its own data. Data still
  waiting at the end of the capture is never printed.
- Sequence numbers that wrap (client ISN `0xFFFFFFFA`) and IPv6 behave the
  same; the IPv6 filter uses `ipv6.src`/`ipv6.dst`.
- **IPv4 fragments** (`fragment_cases()`). With `ip.defragment` on (the
  default) a frame with the first piece of a fragmented datagram carries no
  TCP: a lone first piece of a new connection takes no stream number (the next
  connection is stream 0), and when the second piece arrives the completing
  frame prints the whole 40-byte segment. A first piece that the frame does not
  hold whole (cut 4 bytes short by the snapshot length, or a frame 4 bytes
  shorter than its IP total length) is not reassembled: it is a TCP segment of
  unknown length, as below, and takes stream 0. With `-o ip.defragment:FALSE` the
  first piece is a TCP segment of unknown length: it takes a stream number but
  prints nothing and does not set Node 0 (a stream made of it alone prints
  `:0`), so the data after it waits for a hole. oxishark does not reassemble
  fragmented TCP yet: with the default it leaves such frames out, which is
  right until a datagram completes (#715).

Every TCP stream (up to twelve per file) of `corpus/` and `web/examples/`
matches byte for byte in all four modes, among them
`web/examples/retransmission.pcap` (fast and timeout retransmissions),
`corpus/synthetic/tcp_back_ooo.pcap`, `tcp_retransmission.pcap`,
`web/examples/reassembly.pcap`, `httppipe.pcap`, `varied.pcap` and `bad.pcap`.

### Temporary directory validation (#59)

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, append `--temp-dir /tmp`
or `--temp-dir=.` to `tshark -nr corpus/synthetic/arp_icmp.pcap -Tfields
-eframe.number`. Both print the same four rows. An empty argument, a
nonexistent directory, a file or a second setting exits 1 with no rows.
An invalid first path takes precedence over a duplicate. On Linux with
4.6.10, a directory owned by the caller with mode 0700 worked. Removing
any of its owner read, write or execute bits gave "not a writable directory"
when tested as an unprivileged user.

### TCP and HTTP column labels (#123)

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, compare
`-n -r - -Tfields -etcp -ehttp` on the IPv4 and IPv6 header prefixes
in `transport_labels` in `tools/oracle/record_fields.py`. At four bytes
the TCP label shows the numeric port pair. It adds Seq when available,
Ack when the ACK bit is set, and Len when the flags and length are
available. An invalid 16-byte header length omits Len. The sequence
values follow the relative-number preference. An HTTP layer prints
the literal `http`.

### Radio and SSDP labels (#123, #417)

With `-nr corpus/synthetic/radiotap.pcap -Tfields -eradiotap -ewlan`
on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, four captured bytes
give `Radiotap Header v0, Length 8`. After two more bytes past that
header the ordinary data title is `IEEE 802.11 Data`. At 24 MAC bytes
it gains `, Flags: ........`. With all bits set the flags read
`opmPRMFT`. An advertised FCS adds `C`. Four-address data needs
30 bytes. QoS data needs two extra bytes before even the title appears.

For the 64 type/subtype combinations with zeroed bodies see
`tools/oracle/record_fields.py`. On 4.0.17 frame control bytes
`34 00` and `54 00` give `Unrecognized (Reserved frame)` and
`VHT/HE NDP Announcement`. On 4.2 and later they give `TWT Ack` and
`VHT/HE/EHT/RANGING NDP Announcement`. The Control Wrapper flags
appear at 18 bytes through 4.2 and 16 bytes from 4.4. These checks
cover basic headers. Variable trigger user information, non-default
Block Ack bitmaps and vendor-specific radio fields remain outside them.

In `tools/oracle/ssdp.py`, `-Tfields -essdp` gives the literal
`ssdp` on 32 of 80 fresh-port frames. A later datagram on an
established SSDP conversation may also get this label. The selection
includes packets hidden by display filtering when tracking the pair.

### ARP and application labels (#123)

With `-n -T fields` on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10:

- `-e dns`, `-e mdns` and `-e llmnr` distinguish queries and responses
  from the high bit of the flags. Four captured bytes of UDP payload
  suffice. A UDP Decode As rule changes which column gets the label.
- With a single payload byte, `-e ntp` gives the version and mode.
  Versions 0 and 5 through 7 are reserved. Modes 6 and 7 appear as
  `control` and `private`, shorter than the descriptions in `-G values`.
- For Ethernet/IPv4 ARP, `-e arp` gives `arp` from the hardware type
  until all four addresses arrive. Equal protocol addresses give a
  gratuitous request or reply. A request with equal addresses and zero
  target hardware address is an announcement. For distinct protocol
  addresses and a zero sender IP, 4.6.10 labels a request `ARP Probe`
  even with a nonzero target MAC. The earlier four binaries require
  a zero target MAC to show that label.

See `application_labels` and `arp_labels` in `tools/oracle/record_fields.py`
for the exact packets and command lines.

### Numeric IP labels (#123)

With `-n -T fields -e ip -e ipv6`, 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10
show `ip` starting at the first IPv4 byte, the source at 16 bytes and
the destination at 20 bytes for a header without options. With the loose
source route `83 07 04 01 02 03 04 00`, the destination becomes `1.2.3.4`
at 27 bytes and the original destination follows as `Via`. IPv6 shows
`ipv6` even with zero captured bytes after its EtherType and waits for
all 40 bytes to show both addresses. The generated `ip.version` on
IPv6 does not by itself produce an `ip` label.

For a truncated echo request, `-e icmp` prints `icmp` starting at six ICMP
bytes, but `-e icmpv6` can print `icmpv6` with no payload bytes after the
IPv6 header. For a truncated IPv6 authentication header, `-e ah` starts
at two bytes. With IPv4 reporting an ESP header, `-e esp` prints `esp`
even when no ESP bytes were captured. The packet boundaries are in
`tools/oracle/record_fields.py`.

### Ethernet and UDP labels (#123)

With `-n -T fields -e eth -e udp`, 4.0.17, 4.2.2 and 4.2.6 label an
Ethernet II header with the source and destination MAC addresses. The
4.4.19 and 4.6.10 binaries print `eth`. All five print `IEEE 802.3 Ethernet`
with a trailing space for lengths 1 through 1500 and use Ethernet Unknown
with both addresses for 1501 through 1535. Zero follows Ethernet II.
The UDP label appears with both ports at four captured UDP bytes and is
also present in an ICMP quote. See `tools/oracle/record_fields.py`.

As with separate port columns, compare fragmented input with
`-o ip.defragment:FALSE`. On `corpus/synthetic/ipv4_fragments.pcap` the
default 4.6.10 dissection moves the 5000 to 6000 label from frame 1 to
frame 4 (the existing #100 distinction).

### Selected DNS header flags (#123)

Run `python3 tools/oracle/dns_flags.py` with each reference binary on PATH.
The probe uses DNS, mDNS and LLMNR queries and responses, including cuts
before and after the flags word. In selected fields, JSON and EK, 4.0.17
uses 0 and 1 for booleans. 4.2.2, 4.2.6, 4.4.19 and 4.6.10 use False and
True. Opcode and reply code are decimal. Reply code, AA and RA are absent
on queries. LLMNR omits AA, RD and RA. On 4.6.10 selecting layer 1
after `-d udp.port==5355,dns` gives ordinary DNS flags even though the
port alone would suggest LLMNR. The seven field definitions and their
value rows from `-G fields` and `-G values` agree across the five binaries.

### ARP capture cuts in raw JSON

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, `-T jsonraw -j frame`
shows `_ws.short_raw` for every incomplete prefix of an unpadded
28-byte Ethernet/IPv4 ARP message. With zero or one payload byte
there is no ARP layer. From two bytes onward, `arp_raw` covers just
the captured prefix and its offset follows any tags. At 28 bytes the
short marker disappears. See `arp_cuts` in `tools/oracle/raw_json.py`
for request and reply opcodes with zero, one and two tags.

### Raw AH and ESP spans (#77)

With `-T jsonraw -j frame`, an eight-byte ESP header has an
`esp_raw` span even when zero bytes were captured. Its filtered
layer first appears at four bytes. A terminal AH (next header 59)
on IPv4 gets a separate span starting at two captured bytes.
On IPv6 the AH extends `ipv6_raw`. In 4.0.17, 4.2.2 and 4.2.6
only a complete AH extends it. In 4.4.19 and 4.6.10, once two
bytes are available the span includes all captured AH bytes.
See `ipsec_cuts` in `tools/oracle/raw_json.py` for 12-byte and
24-byte AH examples and every capture boundary.

### DHCPv6 message header (#539)

With `-nr- -Tfields -eframe.number -edhcpv6.msgtype -edhcpv6.xid -Ydhcpv6`,
the packets in `tools/oracle/dhcpv6.py` match with one captured payload
byte. The sequence 01 ab cd ef yields 1 and 0xabcdef. With only three
bytes the ID is absent. Types 12 and 13 omit the ID even with a full
34-byte relay header. The same UDP ports (546 and 547) select the
protocol in either direction on both IP versions. All five releases
agree at the tested boundaries, including short reported lengths.
The `-G values` list for message types grows from 19 entries through
4.2 to 21 in 4.4 and 23 in 4.6.

### DHCPv4 fixed header (#528)

In `tools/oracle/dhcp.py` a request with six hardware address bytes
needs 34 captured payload bytes for `dhcp.type`. A reply or a zero
address length exposes the opcode, hardware type and length at
three bytes. Hops and transaction ID then require four and eight.
Addresses appear at 16, 20, 24 and 28 bytes. The ID prints as
`0x01223344`. For the request with cookie and options `35 01 01 ff`,
snapshots of 240 through 243 bytes still match `-Y dhcp` but have
empty fixed fields. A datagram ending at the same offset exposes
the fixed fields. The tests cover both UDP port directions.

### Cut DHCPv4 messages (#1349)

Every pair of captured and wire length of small messages, and 40,000 random ones, on 4.2.2, 4.4.19, 4.6.4 and 4.6.10. The
first read that needs more than the captured bytes decides: `_ws.malformed` when it ends behind the datagram, else `_ws.short`.

- The reads end at 1, 2 and 3 bytes, for a request with a hardware address then at 28 and behind that address, where the
  protocol gets its name (a reply has it from three bytes on); then at 4, 8, 10, 12, 16, 20, 24 and 28, behind an address of
  up to 16 bytes, and at 44, 109 and 236. Before 4.6 the server name is read first: 45, 108, 109.
- The magic cookie (99.130.83.99) needs no read of its own. Where it is not captured, 64 bytes of vendor data are read: a
  message of 265 bytes cut behind 236 to 239 is malformed, one of 300 bytes and more short.
- The options start behind the cookie, and without it at byte 300. So a BOOTP message of 301 bytes and more has values of
  `dhcp.option.type`, too.
- tshark looks through all options before it shows a field. When that runs into the end of the capture, the message has the
  protocol, but no field at all: with 301 bytes and more on the wire this is so for every cut before the end option.
- Option 53 gives its first byte whatever its length is. Without a byte it is malformed and the last one that is read, as are
  options 79 and, from 4.6 on, 120.
- Not covered: options with an inner structure that does not fit their length (63, 77, 81, 94, 119, 121, 123 to 125, 146, 158, 249).

### DHCPv4 client identifier and hardware address (#554)

On 4.2.2 an option 61 (client identifier) with a seven-byte body repeats
`dhcp.hw.type` once for its first byte when that byte is 1 through 47, so
`-E occurrence=a -E aggregator='|'` prints `0x01|0x01`. Bytes 0 and 48
through 255 add nothing (byte 255 starts a DUID layout instead). Types 1 and
6 also add `dhcp.hw.mac_addr` for the six bytes that follow. Other body
lengths add neither field. Each option counts only when its whole body
is captured, in either order of repeated options, and the end option stops
the walk; a message that ends inside an option keeps the fields found so far.

On 4.6.10 a message with option 61 twice gives neither occurrence (4.0.17 through 4.4.19 count both).

The fixed header gives `dhcp.hw.mac_addr` only for a six-byte hardware address
with hardware type 1 or 6. Other lengths expose the bytes through
`dhcp.hw.addr` and `dhcp.hw.addr_padding`, which oxishark does not support
yet. `tools/oracle/dhcp.py` covers all 256 hardware type bytes, body lengths 0
through 13 and snapshot cuts through the address.

### DHCPv4 options and fixed fields (#554)

`tools/oracle/dhcp.py` compares 94 fields (`dhcp.secs`, `dhcp.flags`,
`dhcp.server`, `dhcp.file`, `dhcp.cookie`, `dhcp.option.type`, `.length`,
`.end`, nine `dhcp.fqdn.*` fields and 77 option fields) on 4.0.17, 4.2.2, 4.4.19 and 4.6.10.
Observed on all of them unless noted:

- Every option with a length byte gives `dhcp.option.type` and `.length`
  even when its body is cut. A run of padding bytes gives one type 0, and the
  end option gives type 0 and `dhcp.option.end` 255 (not 255 as type).
  Nothing follows the end option as a field except padding.
- The 4.2.2 observation in #1145 (synthetic complete wire datagrams) selects
  an option code without a length byte (`0c`) and an option declaring 20
  bytes but containing only three (`0c 14 61 62 63`) with
  `-Y _ws.malformed -T fields -e frame.number`; the hierarchy includes the
  malformed exception. The focused `tools/oracle/dhcp.py` comparison uses
  those exact option tails, valid controls and both filter evaluators.
  A message cut by the capture: see "Cut DHCPv4 messages" below.
- Addresses in list options (router, name servers and others) give one value
  per whole four bytes, so length 9 gives two values. Single address options
  (subnet mask, swap server, broadcast address, router solicitation, requested
  address, server identifier) need length 4 exactly; the same holds for 16-bit
  and 32-bit numbers (length 2 and 4) and for single-byte numbers and booleans
  (length 1). Option 52 takes the first byte of any non-empty body; 55 gives
  one value per byte; 25 and 93 one per two bytes.
- Text options stop at the first NUL. Control characters `\a` through `\r` show
  as backslash escapes, bytes of 0x80 and above as U+FFFD. Text with a NUL
  only gives an empty value for an empty body. `dhcp.server` and `dhcp.file`
  behave the same way and give an empty value when all bytes are zero.
- Booleans print `True` and `False` (1 and 0 on 4.0).
- `dhcp.cookie` appears only for 99.130.83.99, and options are read only then.
- 4.6.10 joins the bodies of an option repeated in one message and decodes the
  result once (two hostname options `A` and `B` give `AB`, two option 61 give
  nothing because 14 bytes is not a client identifier). The type and
  length entries stay per occurrence. 4.0.17 through 4.4.19 decode each
  occurrence.
- Option 81 needs three bytes: flags (`dhcp.fqdn.flags`, the high four bits as
  `dhcp.fqdn.mbz`, then the N, E, O and S bits), two response codes and a name. The
  name is plain text unless the E bit is set; then it is DNS labels joined with dots,
  and `<Root>` for a lone zero label. A label running past the option stops the
  option walk (no later option gives fields, not even type and length).
- Options 43, 63, 77, 82 (and others with sub-options) add sub-option fields and, if
  malformed, stop the option walk; they are not modelled (#631 for option overload).

### Mandatory LLDP fields (#523)

In `tools/oracle/lldp.py`, the Ethernet payload
`020704020000000001040405657468060200780000` gives chassis subtype
4, port subtype 5 and TTL 120. With the original length preserved,
`-Y lldp -Tfields -e lldp` prints `lldp` even at zero captured payload
bytes. On 4.0.17, 4.2.2 and 4.2.6 the subtypes first appear at 9
and 15 captured bytes. On 4.4.19 and 4.6.10 they appear at 3 and 12.
All five show the lifetime from byte count 19. Both 0x88cc and 0x8942
work with and without a VLAN tag. The 0x88b5 control has no LLDP fields.

### Ethernet MPLS label fields (#513)

Using `tools/oracle/mpls.py` with `-nr- -Tfields -eframe.number
-empls.label -empls.exp -empls.bottom -empls.ttl`, TShark 4.0.17,
4.2.2, 4.2.6, 4.4.19 and 4.6.10 report the first entry only after
four bytes. The bare `mpls` filter begins matching at the same cut.
With words 0x03039c40 and 0xfffff103 the labels are 12345,1048575,
the experimental bits are 6,0, the bottom flags are 0,1 and the
TTLs are 64,3. Both Ethernet types work behind a VLAN tag.
An incomplete next word leaves the preceding values intact.

### Raw LLDP spans (#77)

In `tools/oracle/raw_json.py`, `lldp_raw` starts immediately after
the EtherType even before the first subtype is available. The
filtered object appears with that subtype. A capture ending after
the TTL has no short marker, but the next byte starts the end TLV
and triggers one. At 60 wire bytes, 4.0 and 4.2 include padding in
the span and show a short marker for cut padding with zero TTL.
With 4.4 and 4.6 the span ends at the end TLV. Partially captured
padding gives a short marker on untagged frames with 46 bytes of
reported payload, absent with a VLAN tag and 42 bytes.

A single-tag frame with 64 wire bytes (four trailer bytes after the
minimum frame, #530) and zero padding after the end TLV, captured
at 58 through 64 bytes: on 4.0.17, 4.2.2 and 4.2.6 `lldp_raw` holds all
captured payload bytes (40 through 46) and the short marker stops at 60
captured bytes. On 4.4.19 and 4.6.10 `lldp_raw` is 16 bytes and the
marker stays until the last frame. Other wire lengths above 60 behave
irregularly (for example, untagged 64-byte frames and single-tag frames of
65 through 71 bytes end the marker at different captured lengths) and are not
modelled; oxishark reports an unsupported layout for them.

### Raw MPLS spans (#77)

In `-Tjsonraw -j frame`, each complete Ethernet MPLS entry contributes
a four-byte `mpls_raw` span. With `--no-duplicate-keys` two or more
entries form arrays of spans and filtered objects. A capture cut
before the next label or the first payload byte gives `_ws.short_raw`.
When the wire ends at the bottom entry, the malformed marker points
at the start of the stack. A payload starting with 0xff gives a
`data_raw` span for the captured portion. See `mpls_cuts` in
`tools/oracle/raw_json.py` for both EtherTypes, with and without VLAN.

### Raw VRRP spans (#77)

For IP protocol 112 in `vrrp_cuts` (`tools/oracle/raw_json.py`), all
five releases emit `vrrp_raw` from the first captured byte, and
`vrrp` from the fourth. The span starts at offset 34 over IPv4 or 54
over IPv6 and covers every captured advertisement byte. With one
IPv4 address and authentication type zero, a 20-byte version 2
advertisement loses `_ws.short_raw` at byte 12. The remaining eight
bytes still contribute to the raw length. Version 3 has no such tail.

### Raw IGMP spans (#77)

For IPv4 with eight reported membership bytes, `-T jsonraw -j frame`
shows `igmp_raw` from the second captured byte for a query (0x11)
and the first for 0x12, 0x16 and 0x17. A shorter capture shows only
the short marker after IP. With one to seven bytes captured and the
span present, it includes all captured IGMP bytes followed by a
separate short marker. See `igmp_cuts` in `tools/oracle/raw_json.py`.

### Raw DCCP spans (#77)

For a DCCP Data packet with no options or payload, `-T jsonraw -j frame`
shows `dccp_raw` as soon as both ports are present. The span includes
all captured DCCP bytes. Before the fourth byte only `_ws.short_raw`
follows IP. The short marker disappears when all 12 or 16 bytes are
present, depending on the sequence number format. See `dccp_cuts`
in `tools/oracle/raw_json.py` for both IP families and sequence lengths.

### Raw SCTP spans (#77)

With `-T jsonraw -j frame`, a capture ending before byte 12 of the SCTP
common header has only `_ws.short_raw` after IP. Once the header is
complete, `sctp_raw` spans all captured SCTP bytes, including a partial
control chunk. The short marker then follows SCTP only when the packet
is incomplete. See `sctp_cuts` in `tools/oracle/raw_json.py` for IPv4,
IPv6, verification tags 0 and 0x12345678, and four-byte chunks of types
8, 11 and 14 with zero flags.

### Raw echo spans (#77)

With `-T jsonraw -j frame` on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10,
the ICMP echo span appears from six captured bytes. ICMPv6 starts with
an empty raw span and gains the filtered placeholder at one byte.
Both spans end at the capture boundary. For an incomplete echo header,
the first unmet boundary is 1, 2, 6 or 8 bytes for IPv4, and 1, 2, 4,
6 or 8 for IPv6. If the wire length covers that boundary, the final key
is `_ws.short_raw` at offset zero. Otherwise `_ws.malformed_raw` starts at
the enclosing IP header and has a filtered placeholder. See `echo_cases`
in `tools/oracle/raw_json.py` for requests and replies over Ethernet,
tagged Ethernet and raw IP.

### Raw UDP spans (#77)

On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, with
`-T jsonraw -j frame`, a UDP header cut after zero to three bytes
has only `_ws.short_raw` after IP. At four to seven bytes `udp_raw`
covers the available header first. For ports 60000 and 61000 and a
32-byte payload of 0x99, the first four captured payload bytes suffice
for `data_raw`. With 32 zero bytes the boundary is ten. Before that,
the short marker follows the eight-byte UDP span. With a three-byte
payload, a single captured byte suffices for `data_raw`. See `udp_cuts`
in `tools/oracle/raw_json.py` and #468 for a separate DTLS case.

With `-T jsonraw -j frame`, the eight-byte UDP header is followed
by `ntp_raw` covering the entire NTP payload. This includes control
and private messages, tails beyond byte 48 and short messages.
For example, a one-byte NTP message in tagged IPv4 Ethernet gives
offset 46 and length 1. The accompanying `_ws.malformed_raw` has
offset 18 and length 0 (the start of IP). The latter offset is 0
on bare IP and 20 on Linux cooked v2, including for IPv6. Empty UDP
datagrams end at `udp` even on port 53 or 123. An unclaimed UDP payload
has a separate `data_raw` span. See `ntp_cases` in `tools/oracle/raw_json.py`
on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10.

### Raw JSON on IP links (#77)

The `link_cases` probe in `tools/oracle/raw_json.py` places the same UDP
DNS query after IPv4 and IPv6 headers in classic pcap and on interface 1
of mixed Ethernet/IP pcapng files. With `-T jsonraw -j frame`, NULL and
LOOP give a four-byte `null_raw` span. PPP with address, control and a
two-byte protocol gives a four-byte `ppp_raw` span. Linux cooked v1 and
v2 both use `sll_raw`, with lengths 16 and 20 respectively.

For link type 101, the whole packet is repeated in `raw_raw` with offset
zero and no accompanying filtered `raw` object. The IP header starts at
offset zero too. With 228 (IPv4) or 229 (IPv6), 4.0.17, 4.2.2, 4.2.6
and 4.4.19 omit `raw_raw` entirely. On 4.6.10 these two types use the same
shape as 101. The shape follows the packet interface in a mixed capture.

### ICMP echo response statistics

In 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, `-nqr - -z icmp,srt`
counts each IPv4 echo request with a captured eight-byte header. Repeating a
request keeps only the latest timestamp for the first matching reply.
Changing either address, the identifier, the sequence or the checksum alone
prevents a match. Reversing the address pair is optional. Changing only the
code byte without updating the checksum still yields a match. The expected
reply checksum is the request checksum adjusted for removing the type byte
(RFC 792, Internet checksum).

For `-z icmpv6,srt`, ICMPv6 types 128 and 129 use the same eight-byte
boundary and matching rules. The type change adds 0x0100 to the message
word, so the expected checksum decreases by 0x0100 with end-around
borrow. The IPv6 pseudo-header is unchanged when swapping addresses.
In `tools/oracle/icmp_srt.py` the IPv6 payload 23 1b gives a request
checksum of 0x0100. Either 0x0000 or 0xffff in the reply matches.
The IPv4 payload ff d4 gives a request checksum of 0xf7ff with the
same two accepted replies. Neither zero encoding matches an unrelated
request with the sample payload `abc`.

Minimum and maximum frame numbers refer to replies, with the first winning
ties. The maximum starts at zero even with a negative round trip. Durations
of 1 and 3 ms yield a median of 2.000 and a sample deviation of 1.414.
Without requests the last frame column has no trailing spaces. Reproduce
with `python3 tools/oracle/icmp_srt.py`.

On all five versions, appending a comma to `icmp,srt` leaves the filter
heading blank instead of printing `<none>`. In the three-pair sample,
`-z 'icmp,srt,frame.number > 1'` yields two requests, three replies
and 4294967295 lost. All three durations contribute, including the
reply to the hidden request. The loss count wraps modulo 2^32.
With `icmp.type == 0` the table is empty even though all three replies
pass the filter. With `icmp.type == 8` all three requests count as lost.

### Automatic session resets (#53)

With `-M 2` and nine input packets one second apart in
`tools/oracle/read_filter.py`, the fourth input packet is numbered
2. Its relative time, captured delta and displayed delta without
a filter are all 3 seconds. Packet 3 has a displayed delta of 1
and a captured delta of 0 (empty in 4.6). With `-c 2` there is no
reset message. With `-c 3` there is one. Each pair of distinct
header-only connections gets stream IDs 0 and 1. The last `-M`
wins. Zero, negative, nondecimal, overflowing and two-pass cases
exit with status 1 on the five tested releases.

### Read filtering and packet numbers

On TShark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, run
`tshark -2 -nr docs/samples/dns_basic.pcap -R 'udp.dstport == 53' -Y ipv6 -Tfields -eframe.number`.
The third input packet prints as 2. With `-R ipv6 -c1` and no display
filter, it prints as 1. Replacing the read filter with
`frame.number > 1` selects nothing, consistent with testing each
candidate as one plus the number retained so far. Standard input
fails with status 2 on 4.0.17 and 3 on the newer versions.
See `tools/oracle/read_filter.py` for classic and pcapng examples.

`-c` counts the packets read, not the ones kept, but only a packet that the read filter keeps ends the reading (#832;
observed on 4.2.2, 4.4.7 and 4.6.4). In `corpus/synthetic/ip_fragments.pcap` the packets 3, 6,
7, 12, 15 and 17 pass `-R 'ip.flags.mf == 0'`. `-c` 1 to 3 prints one packet, 4 to 6 two, 7 three, 8 to 12 four, 13
to 15 five: the reading ends with the first kept packet whose place in the file is N or later.

### Selected JSON and EK fields on the second pass (#53)

With `-2 -nr docs/samples/dns_basic.pcap -R ipv6 -T json -e frame.number
-e udp.port -e frame.time_relative`, the retained packet is number 1,
with ports 55555 and 53 and a relative time of 2.000000000. With
`-T ek`, the layer keys use underscores and the timestamp is
1700000002000. With `-R 'frame.number > 1'` JSON emits an empty array
and EK emits no records. See `tools/oracle/read_filter.py`.

### Time references with read filters (#53)

For the nine packets spaced one second apart in
`tools/oracle/read_filter.py`, run `-2 -R ipv6 -Tfields -eframe.number
-eframe.time_relative -eframe.time_delta -eframe.time_delta_displayed`.
On 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 the retained packets
have relative times 2, 5 and 8. Both deltas on the second retained
packet are 5, consistent with references to packet one using the
capture origin. The next deltas are 3. With `-Y 'frame.number > 1'`
the second retained packet has no previous displayed packet, so
its displayed delta is empty in 4.6.10 and zero on the other releases.
With `-R 'ipv6 || frame.time_delta > 3'`, relative times are 2, 4,
5 and 8. Rejected candidates do not move the delta reference.

## Ethernet, VLAN and ARP fields (tshark 4.2.2)

Observed with `tools/corpus/gen_link.py` (`corpus/synthetic/link_fields.pcap`) and
`tools/oracle/link_fields.py`, which compares `-T fields` output byte for byte, also at every
capture cut through the headers.

- Type/length at bytes 12-13: 0 shows `eth.type` 0x0000 at any frame size (both a 60 byte and
  a 1600 byte frame, also with all-zero addresses; #571). 1-1500 shows `eth.len`, 1501-1535
  shows `eth.invalid_lentype` (e.g. `0x05dd`) and no type, 1536 and above shows `eth.type`.
- `eth.dst.oui`, `eth.src.oui` and `eth.addr.oui` print the first three address bytes as a
  decimal number (`aa:bb:cc` is 11189196). `eth.ig` and `eth.lg` print two booleans (destination
  first); bit 0x010000 of that number is the group bit and 0x020000 the local bit.
- `-Y vlan` matches once the two TCI bytes are captured. `-Y ieee8021ad` matches once two bytes
  of the tag are captured, but its `id`, `priority` and `dei` only appear with the whole four
  byte tag. 0x88a8 starts an `ieee8021ad` tag, 0x8100 and 0x9100 a `vlan` tag. `vlan.dei` is a
  boolean, `ieee8021ad.dei` the number 0 or 1. After a tag `vlan.etype` shows the next type;
  a value up to 1500 is shown as `vlan.len` instead.
- ARP: `arp.hw.type`, `arp.proto.type`, `arp.hw.size` and `arp.proto.size` appear as soon as
  their bytes are captured. Sender and target addresses are `arp.*.hw_mac` for hardware type 1
  or 6 with size 6, otherwise `arp.*.hw` (plain hex); `arp.*.proto_ipv4` for protocol type
  0x0800 with size 4, otherwise `arp.*.proto`. A packet that ends inside the addresses, cut by the capture or short as sent, shows no address for
  opcodes 1, 2, 4 and 6 before the whole packet; for 3, 5 and 8 from the third address on; for
  9 and 11-23 from the sender protocol address on; other opcodes show each address when its
  bytes are present.
- `arp.isprobe`, `arp.isgratuitous` and `arp.isannouncement` print `True` when they apply
  (an announcement is also gratuitous). They follow the same classification as the info column.
- LLC with SNAP (DSAP/SSAP 0xaa, control 3, OUI 0) behind an 802.3 length hands the packet to
  the EtherType dissector (`-Y udp` matches an IPv4 datagram carried this way).
- Padding, trailer and FCS (`eth.padding`, `eth.trailer`, `eth.fcs`, `eth.fcs.status`; #651).
  Observed with `corpus/synthetic/link_trailers.pcap` (IPv4, IPv6, ARP, 802.3 with LLC, one and
  two VLAN tags, each followed by 0 to 24 extra bytes of zeros, a fill and zeros ending in a
  non-zero byte) whole, cut at every byte, and as a pcapng capture whose packet flags declare a
  four byte FCS (`tools/oracle/link_fields.py`, tshark 4.0.17 to 4.6.10). Let `E` be where the
  payload ends (14 + IPv4 total length, 54 + IPv6 payload length, 22 + 2 * (hardware + protocol
  size) for ARP, 14 + the length of an 802.3 frame, or the length behind a VLAN tag; a length
  that is missing, inconsistent or beyond the frame leaves the bytes unexplained and shows
  nothing) and `L` the frame length. Frame bytes after `E` are shown like this:
  - Padding: when `L` is 60 or more and `E` is below 60, the bytes from `E` to 60 are
    `eth.padding` if they are all zero (4.0 to 4.2) or, from 4.4 on, the leading zeros among them.
    A capture that ends before the decision can be made shows nothing for those bytes. Behind
    VLAN tags 4.4 and later take 60 + 4 per tag as the minimum.
  - FCS: for a plain (untagged) frame of 64 bytes or more, after the padding, the last four
    bytes are `eth.fcs` (big endian value, never verified: `eth.fcs.status` is 2) and are
    left out of `eth.trailer`. It needs all four bytes captured. A pcapng packet flag declaring
    a four byte FCS makes the last four bytes the FCS in any frame, whatever its size; with
    padding found and fewer than four bytes left after it nothing more is shown.
  - Trailer: the rest is `eth.trailer`, or `vlan.trailer` behind a 802.1Q tag. Behind an 802.1ad
    tag nothing but the padding is shown. A tagged frame has no `eth.fcs` unless declared.
  - Other protocols claim some trailers first (`vssmonitoring`, `f5ethtrailer`, `prp`): then
    these fields are empty. The oracle skips those rows.
  - `-o eth.check_fcs:TRUE` (the last four bytes of a plain or declared frame checked against
    a CRC-32 of the rest) makes `eth.fcs.status` 1 or 0 and adds an expert message; not done.
  - `-Y _ws.short` and `-Y _ws.malformed` also find frames for what stands behind the payload
    (#1379, "Ethernet trailers" in `tools/oracle/malformed_items.py`, no declared FCS). Behind an
    IP packet the exception is a node of `-z io,phs` below the payload. The capture has to hold a
    byte behind the payload, and may end inside what follows:
    - padding, as far as all captured bytes are zero: short;
    - the last four bytes of a frame that has an FCS as above: short;
    - a trailer (without FCS) of 8, 9, 12 or 13 bytes with fewer than eight captured: short, for
      tshark compares it with a trailer of VSS Monitoring;
    - a trailer (with or without FCS) of three bytes, from 4.4 on: malformed. tshark looks for a
      redundancy control trailer (IEC 62439-3: sequence number, LAN 0xa or 0xb with the size,
      0x88fb), which has six bytes. Five or four bytes with that end are malformed as well.
  - Not worked out: exceptions in trailers of F5 (zeros, up to 4.6.4), and padding and trailers of
    802.3 and VLAN-tagged frames with a declared FCS,
    an IPv4 header with version 6, and trailers behind MPLS, LLDP and other payloads.

### IP, IPv6 and UDP header fields (observations on 4.0.17 to 4.6.10)

Compared with `-T fields` on `corpus/synthetic/ip_fields.pcap` and the generated corpora.

- `ip.dsfield` prints as `0x%02x` and `ip.dsfield.dscp` and `.ecn` as decimal numbers. `ipv6.tclass` prints as eight hex digits (`0x000000b9`), `ipv6.flow` as six (`0x012345`), `ipv6.tclass.dscp` and `.ecn` as decimal.
- `ip.checksum.status` and `udp.checksum.status` are `2` (Unverified) while checksum verification is off, which is the default.
  A zero UDP checksum is `3` (Not present) over IPv4 and `4` (Illegal) over IPv6; in the quote of an ICMP error it is `3` for both (#869).
- IPv4 protocols 0, 43, 44 and 60 (extension headers carried directly in IPv4) produce the same `ipv6.hopopts.*`, `ipv6.routing.*`, `ipv6.dstopts.*` and `ipv6.fraghdr.*` fields as IPv6, including inside an ICMP-quoted packet.
- The extension header's `nxt`, `len` and `len_oct` appear together and only when both the first and second byte are captured. The option fields (`ipv6.opt.type` and, except for Pad1, `.action`, `.change`, `.rest`, `.length`) appear as long as the option's type and length bytes are captured, even if the option data is cut. `ipv6.opt.router_alert` and `ipv6.opt.jumbo` read two and four bytes at the option start whatever the declared option length is.
- Booleans (`ipv6.fraghdr.more`, `ipv6.opt.type.change`) print as `1` and `0` on 4.0.17 and as `True` and `False` on later releases.

## ICMP and ICMPv6 fields

Observed on tshark 4.2.2 and 4.6.10 with `tools/oracle/icmp.py`: every message of
`corpus/synthetic/icmp_types.pcap`, `icmpv6_types.pcap` and `icmpv6_mld.pcap` whole, cut by the snapshot length at every byte, and cut on the wire
(the IP length shrinks with it), `-T fields` rows and a few `-Y` selections compared.

- A field is shown once all its bytes are captured. `icmp.checksum.status` is 1 or 0 only when the whole message is captured;
  a message cut by the snapshot length, quoted in an error, or sent in a fragment (more-fragments set) gives 2.
  `icmp.checksum_bad` (and `icmpv6.checksum_bad.expert`) is present for status 0. ICMPv6 sums a pseudo-header of the IPv6 addresses.
- Either ICMP is read behind either version of IP: protocol 1 in IPv6 is `icmp`, protocol 58 in IPv4 `icmpv6` with a checksum over the IPv4
  addresses (#1265; the messages of the first two captures in the other version, on 4.2.2, 4.4.19, 4.6.4 and 4.6.10).
- Echo and timestamp/mask messages show `icmp.ident`, `icmp.ident_le`, `icmp.seq`, `icmp.seq_le`; `icmpv6.echo.identifier` is hex, the sequence decimal.
- Types 3, 11 and 12 (RFC 4884): a non-zero byte 5 is `icmp.length` (words) with `icmp.length.original_datagram` (bytes), and the
  `icmp.unused` bytes around it are split in two. Type 3 code 4 shows `icmp.mtu`, type 12 `icmp.pointer`. Router advertisements
  show addresses and preferences only when the entry size is 2.
- **A length of the original datagram that ends inside the quoted packet** (#1274; `check_short_lengths()` in `tools/oracle/icmp.py`, 4.0.17,
  4.2.2, 4.4.19, 4.6.4 and 4.6.10 alike). In types 3, 4, 11 and 12 with a length byte w that is not zero, tshark shows 4 * w bytes behind the quoted
  header, although the length counts the header too. The size of the header is 4 times the low half of its first byte. With w=1 a quoted UDP
  datagram has its ports and no `udp.length`, and a TCP segment has `tcp.seq` from w=2 on and `tcp.flags` from w=4 on; the frame is not malformed for
  that. All is shown when the third and fourth byte of the quoted packet (the total length of IPv4, the end of the flow label of IPv6)
  say no more than the header and 4 * w bytes, so nearly always for a quoted IPv6 packet. A redirect always shows the header and 8 bytes. ICMPv6
  has no such limit.
- An extension structure (`icmp.ext`) exists when the message reports more than 128 bytes after its header and the third and fourth
  byte of the quoted packet (its IPv4 total length, whatever the version is) say at most 128 (#1242). Types 4 and 5 can have one too; a redirect
  has the second byte of its gateway where the others have the length. It starts at 4 times the length byte (128 when zero;
  **[4.4, 4.6]** also when less than 128) and the item appears once the capture reaches that offset. `icmp.ext.version` needs 1 captured byte,
  `.res` 2, and `.checksum`, `.checksum.status` the whole structure; a checksum of zero is not verified (status 3) and needs only its own bytes.
  Objects are shown for versions 1 and 2: length, class and
  type (an unknown type of class 0 or 1 shows the type twice), MPLS label stack entries (class 1, type 1), interface information
  (class 2) and identification (class 3).
- **How much of a message is read** (#1389; `check_types()` in `tools/oracle/icmp.py`, 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 alike). A capture that
  ends before it is short, a message that does malformed: 8 bytes of types 0, 3, 4, 5, 8, 9, 11, 12, 15 and 16, 20 of a timestamp (13, 14), 12 of
  an address mask (17, 18), 6 of any other. A redirect that quotes nothing is malformed. `io,phs` and `io,stat` leave out a source quench (4)
  of six or seven bytes. With an entry size of 2 a router advertisement needs all of its addresses, with any other size none. Not done: what
  follows the addresses (the extensions of Mobile IP), and the extended echo (42 and 43, RFC 8335).
- **How the objects of an extension structure end** (#1387; `check_extensions()` in `tools/oracle/icmp.py`, 4.0.17, 4.2.2, 4.4.19, 4.6.4 and
  4.6.10, each error whole and cut at every byte of the structure; also 60,000 random structures).
  - A capture that ends before the structure, or before something that is read of it, is `_ws.short`, in `io,phs` below what is counted of the
    quoted packet. **[4.0, 4.2]** An object is read when all of it is captured. **[4.4, 4.6]** Each field is read by itself, and a capture that
    ends in bytes that belong to no field (the padding of a name) is not short.
  - Interface information and identification are read from the message, not from the object: a field may start or go on behind the end of
    the object, and only the end of the message makes it `_ws.malformed`. The next object starts where the length says.
  - Interface information: no address when less than two bytes of the object (and the message) are left for it, and no name when it has none left (an MTU is
    then read from the last byte of the object on). The first byte of the name counts itself. The name is shown when at least one
    byte of the object follows it; a length of zero takes all that is left of the message, and what follows the name is read from the
    length byte on. **[4.6.10]** A length of zero is `_ws.malformed` instead and ends the object.
  - An address of an unknown family ends an interface information object. **[4.0, 4.2]** It is `_ws.malformed` and shows no family.
    **[4.4, 4.6.4]** It is malformed when the object goes on for two bytes or more behind the four of its header.
    **[4.6.10]** It is fine.
  - Interface identification: as many addresses as the address length and the message hold; of an unknown family all the rest of the
    message. Without any byte behind the object header nothing is read, and nothing is malformed.
  - **[4.6.10]** An object length below 4, or beyond the message, matches `_ws.malformed` and has no line in `io,phs`.
  - A name shows one replacement character for each byte that is not ASCII.
- **A length of the original datagram that points past the end of the message** (#1242; `check_lengths()` in `tools/oracle/icmp.py`, 4.0.17,
  4.2.2, 4.2.6, 4.4.19, 4.6.4 and 4.6.10 alike). P is what the message reports after its 8-byte header, Q the length in the third and fourth byte
  of the quoted packet, w the length byte. Types 3, 4, 5, 11 and 12 are malformed when P is more than 128, Q at most 128 and 4 * w more
  than P: P=140 and Q=92 with w=35 is fine and with w=36 malformed; P=128 is never malformed and P=129 is with w=33; Q=128 with w=255 is
  malformed and Q=129 is not. All 256 types were tried, and all codes of 3, 11 and 12.
  - ICMPv6 types 1 and 3 have neither limit, and count units of eight bytes in a signed byte: malformed when the distance `|8 + 8 * w|` is
    more than the size of the message, never for w=0. A message of 236 bytes is malformed for w of 29 to 225 and not for 226 to 255,
    where tshark reads an extension counted back from the end (not reproduced; the packet list names no message then, and its line has
    the mark `[oxishark]`). Types 2 and 4 are not affected.
  - The frame has no `icmp.ext`, and everything else a frame with a valid length has: the quoted headers, `icmp.length` and
    `icmp.length.original_datagram`. The line of the packet list ends in `[Malformed Packet]`, `io,phs` has `_ws.malformed` behind what is
    counted of the quote (`icmp:data:_ws.malformed` up to 4.4, `icmp:_ws.malformed` on 4.6), and `io,stat` counts the frame.
  - An error quoted in an error has no such exception, and one that is put together from its fragments does. In a first fragment that is not
    put together (`ip.defragment` or `ipv6.defragment` off) it is `_ws.unreassembled` instead (`check_first_fragments()`). What a first
    fragment lacks is unreassembled there for the other protocols above IPv6 too, as above IPv4.
  - A snapshot that cuts the frame behind the quoted packet changes nothing. One that cuts the quoted packet leaves the frame short where the
    dissection of the quote runs into the cut, and malformed elsewhere (P=140, Q=92, w=36 with a quoted UDP datagram: 36 captured bytes of
    the message and 46 to 148 malformed, the other cuts short). Which cuts those are is known for few protocols: oxishark calls the frame
    malformed only when the whole quoted packet is captured.
- Booleans of the ICMP extension objects (`icmp.mpls.s`, `icmp.int_info.ifindex`, `ipaddr`, `name_present`, `mtu_present`) print as `True`/`False` in `-T fields` output on 4.2 and later and as `1`/`0` on 4.0.17, like every other boolean field (#1000; `tools/oracle/icmp.py`).
- Echo pairing (#626; `tools/oracle/icmp_pairs.py`, 4.0.17 to 4.6.10 alike): an echo reply (`icmp` types 8 and 0, `icmpv6` 128 and 129)
  shows `resp_to` (the number of its request) and `resptime` (milliseconds) right after the sequence number, for both families
  (`icmpv6.resp_to`, `icmpv6.resptime`). The pairing is the one of `-z icmp,srt`: the endpoints (either direction), identifier, sequence
  number and the checksum adjusted for the type change must match, the code and the payload do not; a later request with the same key
  replaces the earlier one, a reply uses its request up (a second reply gets nothing), and a reply captured before its request
  gets a negative time. Frames are paired in file order whatever the display filter says. The time is printed as a double with fifteen
  significant digits and no trailing zeros, with an exponent below `1e-4`: `1e-06`, `1.5e-05`, `0.0001`, `123456.789012`, `-1e-06`.
  `resp_in` and `no_resp` (on the request) appear only with `-2` (#678): `resp_in` is the number of the reply that took the request up, `no_resp` (printed `1`, `FT_NONE`) stands on every request that no reply took (a later request with the same key replaces the earlier one, which then has `no_resp`; a second reply is shown as a reply to nothing and changes no request). Both come right after the sequence number like `resp_to`. A run that does not use `-2` shows neither. A request to a multicast address (IPv4 224.0.0.0/4, IPv6 ff00::/8) or to 255.255.255.255 never shows `no_resp` (a reply to it still gives `resp_in`); every other destination does, including 0.0.0.0, 127.0.0.1, 240.0.0.0, directed broadcast addresses (10.0.0.255, 169.254.255.255), `::`, `::1` and `fe80::1` (4.0.17 to 4.6.10 alike). `-R` is not supported together with these fields (as for `tcp.reassembled_in`) and is refused with a message. `-Y icmp.no_resp == 1` is an error in tshark (a field without a value cannot be compared) and matches nothing here (#1108). The first pass costs about four times a single pass on a capture made of echo packets. The memory of the first pass is bounded twice: the pairing table of pending requests is capped by `OXISHARK_MAX_FLOWS` (default 100,000, as in a single pass; a request dropped from it shows `no_resp`), and the table of reply frames that the first pass hands to the second holds at most 4,000,000 entries (a separate table from the one of `ip.reassembled_in` and `tcp.reassembled_in`, with its own limit; beyond it the run stops with the "exceeds memory budget" error). `tools/oracle/icmp_pairs.py` runs 142 two-pass captures per release (240 with the single-pass ones; lost, repeated, reordered and cut requests and replies, fragments and IPv6 extension headers) with `-Tfields`, `json`, `ek` and `-Y icmp.resp_in`, `icmp.no_resp`, `icmp.resp_in == 2`.
  A request or reply that arrives in IP fragments takes part as well (#775): the frame that completes the datagram is the one that is
  remembered and shown (`tools/oracle/icmp_pairs.py`: either side or both fragmented, reordered pairs, IPv4 and IPv6; 4.0.17 to 4.6.10 alike).
  An IPv6 datagram whose fragmentable part starts with hop-by-hop, routing or destination options headers (the fragment header's next header 0, 43 or 60, also chained) shows those headers' fields (`ipv6.dstopts.*`, `ipv6.opt.*`, `ipv6.routing.*`) and then the upper layer of the reassembled datagram, so an echo still pairs (#1006). A routing header with segments left puts its last address in place of the destination for the ICMPv6 checksum and the pairing, as for an unfragmented packet; a routing header too short for its type, or any header that runs past the datagram, ends the walk with an exception. Tested by `tools/oracle/icmp_pairs.py` (routing types 0, 2 and 4 with and without segments left, destination, hop-by-hop and chained headers, lost, repeated, reordered, overlapping and quoted fragments) on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10.
- Not done: `icmp.data_time*`, Mobile IP advertisements (`icmp.mip.*`), extended echo (types 42 and 43),
  unknown address families in interface objects, messages cut on the wire inside an interface object, and the ICMPv6 options
  other than those below.
- ICMPv6 neighbor discovery (#627; 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10, every cut of `icmpv6_types.pcap` as above). Fields in
  message order: types 133, 135 and 137 start with `icmpv6.reserved` (four bytes, hex without separators); 135 `icmpv6.nd.ns.target_address`;
  136 `icmpv6.nd.na.flag` (`0x%08x`, then `.r`, `.s`, `.o`, `.rsv` = the low 29 bits) and `icmpv6.nd.na.target_address`; 134
  `icmpv6.nd.ra.cur_hop_limit`, `.flag` (`0x%02x`, then `.m`, `.o`, `.h`, `.prf`, `.p`, `.rsv`), `.router_lifetime`, `.reachable_time`,
  `.retrans_timer`; 137 `icmpv6.nd.rd.target_address` and `icmpv6.rd.na.destination_address`. **[4.6.10]** adds `.flag.s` (0x2) to the
  router flags and narrows `.rsv` to one bit, and adds `icmpv6.opt.prefix.flag.p` (0x10) with a four-bit `.reserved`. Booleans print
  1 and 0 on 4.0. 4.6.0 to 4.6.9 are assumed to behave like 4.6.10 (not verified).
- Options (after the fixed part, from byte 8, 16, 24 or 40): every option shows `icmpv6.opt` (one per option, value 1), `icmpv6.opt.type`
  and `icmpv6.opt.length`; an option of length zero stops the list and is shown as soon as its two bytes are captured (also with fewer than eight bytes left in the message; #834), except right behind a DNS server list option (25) with an even number of units, where a zero-length option that ends the message is not shown. The options of a neighbor discovery message quoted inside an ICMPv6 error are listed like those of a top-level message (`tools/oracle/icmp.py`, 4.0.17 to 4.6.10 alike). Prefix information (3) and PREF64 (38) read their fixed layout (32 bytes; 4 plus the prefix bytes of the length code) whatever length the option announces: when that runs past the end of the message the message is malformed there and no further option is listed (#1008; `tools/oracle/icmp.py` with the frames of `edge_options()`, 4.0.17 to 4.6.10 alike). DNS search list options (31, RFC 8106) show `icmpv6.opt.reserved` and `icmpv6.opt.dnssl.lifetime` (read whole: an option cut inside its first eight bytes is malformed there), then `icmpv6.opt.dnssl` once per name, in the text form of a DNS name (controls escaped, labels joined by dots). The names start at byte 8 and are read until the announced end of the option; a name is not cut at that end and may run on into the bytes after the option, and the next option still starts at the announced end. A zero byte where a name should start ends the list (the padding is not shown), a name that leaves the message makes it malformed, and an option that runs past the end of the message is not malformed by itself. Observed on tshark 4.2.2 over 3,000 random frames (`tools/oracle/icmp.py`, frames of `dnssl_options()`). A label byte of 0x80 to 0xbf is malformed as soon as it is captured, also when the snapshot length cuts the message (short would be wrong there; #1103; `tools/corpus/gen_icmp.py` `dnssl_options()`, 4.0.17 to 4.6.10 alike). A PREF64 option (38) reads 16 bytes; what a longer option has behind them is `icmpv6.unknown_data.expert` (#1008; frames of `edge_options()`, 4.0.17 to 4.6.10 alike). Compression pointers (0xc0 and up) inside a search list are followed here relative to the start of the ICMPv6 message, like a DNS name, but tshark 4.2.2 resolves them relative to some point inside the option and prints other text (`<Name contains a pointer that loops>`, `<Unknown extended label>`, partial names), so that stays a known difference (#1104). In frames cut by the snapshot length, a label byte of 0x40 to 0x7f (an extended label other than 0x41) or a pointer is malformed in tshark where oxishark shows short; the rows of fields are equal (not compared by the oracle; #1463). `tools/oracle/icmp.py` compares `_ws.malformed`, `_ws.short` and the hierarchy of `dnssl_options()` cut at every byte (#1490). The neighbor discovery options 4, 6 and 9 to 18 show `icmpv6.opt.reserved` once the bytes before the reserved part are captured: from the second byte for 4, 9, 10, 12 and 13, from the third for 11 and 16, from the fourth for 17 and 18, and two items from the third byte for 6 (byte 2 is the shortcut limit, then two reserved items, and the last byte of the first unit is shown as unknown data); 14 and 15 show none (#1105). Type 13 reads 16 bytes and shows "Unknown Data" (`icmpv6.unknown_data.expert`) for the rest, type 6 shows it for the last byte of its first unit. Observed on tshark 4.0.17, 4.2.2, 4.4.19, 4.6.4 (CI package) and 4.6.10 with `edge_options()` cut at every byte.
  Fields sit at fixed offsets from the start of the option and are shown when their bytes are captured, even past the length the option
  announces; `icmpv6.unknown_data.expert` appears when the option is longer than what the dissector reads and all of it is captured.
  Types 1 and 2: `icmpv6.opt.linkaddr` and `.src_linkaddr`/`.target_linkaddr` (colon-separated for one unit, plain hex of `8 * length - 2`
  bytes otherwise; for two units the last six bytes are left out when they are all zero). Type 3: `.prefix.length`, `.prefix.flag` and its
  bits, `.prefix.valid_lifetime`, `.prefix.preferred_lifetime`, `icmpv6.opt.reserved` (a field of no value; shown as soon as the bytes before it are
  captured), `.prefix` (16 bytes from offset 16, whatever the option length). Types 5 and 7: `icmpv6.opt.reserved` and `.mtu` or
  `.advertisement_interval`. Type 24: `.prefix.length`, `.route_info.flag` with `.route_preference` and `.reserved`, `.route_lifetime`
  and `.prefix` of 8 (two units) or 16 bytes (three units), none for one unit or four and more. Type 25: `icmpv6.opt.reserved`,
  `.rdnss.lifetime` and one `.rdnss` for every 16 bytes from offset 8 while the offset is inside the option (the last may run into
  the next option). Types 0, 22 and 39 and above (21 up to 4.2) show `icmpv6.undecoded.option`.
  Not done: other option types (4, 6, 9, 10, 11 and so on beyond 25 except 8, 37 and 38: only the type and length are shown) and the redirected header.
  **[4.6.4]** (observed; 4.6.0 to 4.6.9 are not verified) an option of type 21 followed by more options shows every option after it twice
  (`21|22|77` becomes `21|22|77|22|77` in `icmpv6.opt.type`); 4.4.19 and 4.6.10 do not. Not reproduced; the corpus has no type 21.
- Multicast listener discovery (#627; 4.0.17 to 4.6.10 alike, every cut as above). Types 130 (a query of up to 27 captured bytes),
  131 and 132 show `icmpv6.mld.maximum_response_delay`, `icmpv6.reserved` (two bytes, hex) and `icmpv6.mld.multicast_address`. A query
  with 28 or more captured bytes is version 2: `icmpv6.mld.maximum_response_code` (a code from 0x8000 is shown decoded, `(mantissa |
  0x1000) << (exponent + 3)`), the same two fields, `icmpv6.mld.flag` (`0x%02x`) with `.s`, `.qrv` and `.reserved` (the high nibble),
  `icmpv6.mld.qqi` (a code from 128 is shown decoded, `(mantissa | 0x10) << (exponent + 3)`), `icmpv6.mld.nb_sources` and one `icmpv6.mld.source_address` per source captured. Type 143 shows `icmpv6.reserved`
  (two bytes), `icmpv6.mldr.nb_mcast_records` and per record `icmpv6.mldr.mar` (a field of no value), `.record_type`, `.aux_data_len`,
  `.nb_sources`, `.multicast_address`, a `.source_address` per source and `.auxiliary_data` (hex, four bytes per length unit).
  The records are read to the end of the message, whatever number of them it announces (4.2.2).
- Options 8, 37 and 38 (#627): `icmpv6.opt.captive_portal` ends at a NUL, and every byte from 0x80 is U+FFFD; `icmpv6.opt.pref64.plc`
  of 6 and 7 has no `icmpv6.opt.pref64.prefix`.
- ICMPv6 errors: type 1 and 3 show `icmpv6.reserved` (four bytes, hex; the last three when the first one, the length of the original datagram, is not zero: #1242), type 2 `icmpv6.mtu` and type 4 `icmpv6.pointer`, before the quoted packet.
  Not done: `icmpv6.length` and the `icmp.ext` fields of an ICMPv6 error.

## DNS over TCP: flagged segments (#245)

Observed with `corpus/synthetic/dns_tcp_retrans.pcap` (`tools/corpus/gen_dns_tcp.py`), tshark 4.2.6, 4.4.19 and 4.6.10, default TCP
preferences (reassembly and sequence analysis on).

- A segment flagged as retransmission shows no `dns.*` fields. A retransmission that starts at the first byte of an unfinished
  message and runs at least one byte past the end of it completes the message: every version shows `tcp.reassembled.length` and
  `tcp.segment.*`. A retransmission that ends exactly at the end of the message shows no reassembly at all.
- **[4.6]** (4.6.4 and 4.6.10) such a completing retransmission also shows the `dns.*` fields of the message (the bytes held first win where
  they overlap), and what follows the message in it is not read (4.6.4: `-Y _ws.malformed` shows frame 38 only, not 8, 16, 24 and 32 with
  eight stray bytes behind the message). **[4.2, 4.4]** do not show it.
- **[4.6]** (4.6.4 and 4.6.10) a flagged segment cut short by the snapshot length (captured payload shorter than `tcp.len`) is dissected on its own
  captured bytes: `dns.id` and `dns.flags` appear when at least six payload bytes were captured. **[4.2, 4.4]** show nothing.
- Every other case (loss, reordering, repeats in the middle, spurious retransmissions) follows "Lost, late and repeated segments" above.

## DNS record fields (observed with `corpus/synthetic/dns_records.pcap`, `tools/corpus/gen_dns_records.py`, and the generated DNS captures; tshark 4.0.17, 4.2.6, 4.4.19, 4.6.10)

- Fields per record, in the order `-e` lists occurrences: `dns.resp.name`, `type`, `class` (hex, four digits), `ttl`, `len`, then the
  type's own fields. `dns.count.auth_rr` and `dns.count.add_rr` follow the two other counts; a dynamic update (opcode 5) names the
  counts `dns.count.zones`, `prerequisites`, `updates` and `add_rr`.
- A question adds `dns.qry.name.len` (the length of the name as read, before any escaping), `dns.count.labels` (the number of dots
  of the name text plus one, so a dot inside a label counts) and `dns.qry.class`. A name of one character shows length 0 and 0 labels
  (observed for `a`, `b`, `1`, `_`, `A`; `ab` shows 2 and 1). The root shows `<Root>` with length 6 and 1 label, and the other
  placeholder names (`<Unknown extended label>`, ...) show their own text length and 1.
- mDNS bits (#676, `corpus/synthetic/dns_mdns.pcap`, `tools/corpus/gen_dns_mdns.py`; the same on 4.0.17, 4.2.6, 4.4.19, 4.6.4 and 4.6.10,
  fields and `io,phs`; 4.0 prints 1 and 0 where the others print `True` and `False`). On a datagram dissected as `mdns` (the lower of
  the two registered ports is 5353; a datagram between ports 53 and 5353 is plain `dns`) every question adds `dns.qry.qu`
  (the top bit of the class) and every record, an OPT record too, adds `dns.resp.cache_flush` (the top bit of the class, which for
  an OPT record is the top bit of the payload size). Both are shown for `False` as well, and the class is shown without that bit. Over TCP (plain `dns` even on port 5353) neither is
  shown and the class keeps its top bit. `dns.flags.conflict` (flags & 0x400) and `dns.flags.tentative` (flags & 0x100) are shown for every `llmnr` message,
  queries and responses, with any flag value, and for no other. They are bit fields of `dns.flags` like `dns.flags.z`, so the
  registry gets them as header bits that exist for LLMNR only.
- Request and response matching (#677, `corpus/synthetic/dns_match.pcap`, `tools/corpus/gen_dns_match.py`; fields and `io,phs` the same on
  4.0.17, 4.2.6, 4.4.19, 4.6.4 and 4.6.10; 4.0 prints 1 where the others print `True`). One pass, in file order, no `dns.response_in`
  (that one needs a second pass). The key is the conversation (the two address and port pairs, unordered, UDP and TCP apart) and the
  transaction id; LLMNR (4.6 only) is the exception, a response has to travel the other way than its request. A request without an open
  entry opens one (it replaces a finished one silently). A request that finds an entry with no response yet and comes less than five
  seconds after the first one is a retransmission: `dns.retransmission`, `dns.retransmit_request_in` (the first frame) and
  `dns.retransmit_request` (=1); five seconds or more later it starts a new transaction (observed from 4.999999 to 5.0 s). The
  content, flags and names do not matter. The first response gives `dns.response_to` (the request frame) and `dns.time` (nine digits,
  `secs.nanos`). A later response of the same entry, at any time, gives `dns.retransmission`, `dns.retransmit_response_in` (the first
  response) and `dns.retransmit_response` (=1). A response with no entry gives `dns.unsolicited` (a message with QR=1 counts as a
  response); it opens no entry. The state is updated for every message whose id and flags are readable, but the fields show only when
  every record of the message was read, so a message that is malformed or cut inside its records shows none of them (over TCP a
  length prefix larger than the segment still shows them: the bound error comes after the records). Over TCP `dns.length` (the length
  prefix) comes first, whenever id and flags are readable. A segment that shows no DNS (an unfinished message) takes no part.
- LLMNR matching (4.6 only; observed with multicast queries in `dns_match.pcap`): the conversation is the asker's address and
  port plus the server's port, the server's address is any. So an answer sent to the asker matches a query sent to the group, an
  answer to the group from the asker's own address matches nothing, and neither does an answer to another port of the asker.
- tshark stops a frame that would put more than a million items in its tree (the frame shows an exception); records whose lists
  overlap (SVCB `ipv4hint` values that run to the end of the message in 2900 records of seven bytes) hit it: on 4.6.4 and 4.2.x
  999156 addresses are listed, 4.6.10 lists fewer and 4.4 other counts, and `io,phs` shows `_ws.dissector_bug` for the frame
  on 4.4 and 4.6. oxishark stops at the same count as 4.6.4 for that input (`tree_full`, an approximation, not in the corpus)
  and ends the message malformed.
- A `URI` record needs six bytes of the message after the weight (`dns.srv.weight`) whatever its target is (#680): with fewer the
  message is malformed after `dns.srv.weight`; a data length under four is malformed too (4.0 has no `URI` code). The target shows
  when it is printable ASCII.
- An `SPF` record (99) is read like `TXT`, with `dns.spf.length` and `dns.spf` in place of `dns.txt.length` and `dns.txt`; a string
  that runs past the data is malformed after its length (observed on all five versions).
- `A` records by class (#736, `corpus/synthetic/dns_aclass.pcap`, `tools/corpus/gen_dns_types.py aclass`; 4.2.6, 4.4.19, 4.6.4 and 4.6.10
  agree, on port 53 and on mDNS where the cache-flush bit is first taken off the class). Class 1 reads four bytes as `dns.a`. Class 3
  (CHAOS) reads a domain name (compression allowed) as `dns.a.ch.domain` and then a 16-bit number as `dns.a.ch.addr` (shown in octal in
  the tree, decimal in `-T fields`); data of four plain bytes such as 1.2.3.4 is no name, so the packet is malformed with
  neither field, and a name without the two bytes behind it is malformed after the domain. Any other class with data adds
  `dns.a.class.undecoded` (one) and reads nothing; a record without data adds nothing. 4.0.17 has none of the three fields and
  shows four bytes as `dns.a` for every class.
- DNS over TCP with a length prefix of 0 to 13, 29, 30, 100 and 65535 bytes in front of the same 29-byte query (#738,
  `corpus/synthetic/dns_match.pcap`): `io,phs` agrees with oxishark on 4.0.17, 4.2.6, 4.4.19 and 4.6.10; the hierarchy shows `dns`
  from a prefix of 4 on and a malformed item per message that runs on past the prefix. TCP to port 5355 carries no DNS and no
  `sapni` (#737; `corpus/synthetic/dns_mdns.pcap`); 4.0.17 alone adds `data` below `tcp` there, as for any unclaimed TCP payload.
- A tab inside a DNS string (HINFO, NAPTR, TXT, CAA) with the oracle's `-E separator=/t -E quote=n` (#697): the downloaded 4.0.17,
  4.2.6, 4.4.19, 4.6.4 and 4.6.10 binaries write `\\t`, but the Ubuntu 4.6.4-1 package used by CI wrote the tab raw (columns
  shifted in `dns_types.pcap` frames 209 and 212). The corpus keeps tabs out of DNS strings until that build is understood.
- `dns.rr.udp_payload_size` of an OPT record is the class, decimal, except on UDP port 5353 where it is `0x`-prefixed hex of
  class & 0x7fff. An OPT record has no `dns.resp.class` and `dns.resp.ttl`; the TTL shows as `dns.resp.ext_rcode` (hex, two digits),
  `dns.resp.edns0_version`, `dns.resp.z` (hex, four digits), `dns.resp.z.do` and `dns.resp.z.reserved` (hex, z & 0x7fff).
- `SRV` replaces `dns.resp.name` by `dns.srv.service`, `proto` and `name` (the owner split at its first two dots); when the third
  label starts with an underscore the first one is `dns.srv.instance` and the rest shifts by one. `dns.srv.priority`, `weight`,
  `port` and `target` follow.
- `URI` (type 256) shows `dns.srv.priority`, `dns.srv.weight` and `dns.srv.target` (the rest of the data); the target is left out
  when it holds a byte outside 0x20 to 0x7e (observed for `a\x01`, `\xff`, `\xc3\xa9`, a tab and NUL).
- `TXT` shows `dns.txt.length` and `dns.txt` for every string. The data length counts down to exactly zero, so strings that do not
  add up to it run on until they leave the message (the length is added before the string; a string that leaves the message adds
  only its length). A string ends at a NUL byte, each byte from 0x80 up is one U+FFFD, controls stay raw (`-T json` shows them as is;
  every release's `-T fields` writes BEL to CR as `\a` ... `\r`, 4.4 and 4.6 also double the other backslashes).
- Where the record's data runs past the capture, 4.0 and 4.2 add none of the record's fields (the subtree throws first); 4.4 and 4.6
  add them up to the point where the dissection stops. `SOA` shows `mname`, `rname` and then each number that is there.
- Flags: `dns.flags.z` and `dns.flags.checkdisable` exist in queries and responses (not on LLMNR). `dns.flags.authenticated` exists in
  responses, and up to 4.2 also in a query that has the bit set.
- UTF-8 in names: a lead byte takes the continuation bytes it needs as one unit and is never checked for overlong forms
  (`c0 af` is `/`, `c0 80` is `\u0000`); a cut-short unit, a surrogate and a value above U+10FFFF give one U+FFFD for the whole unit.
  Code points 0x40000 to 0xdffff are not printable.

## Display filter `matches`: limits of the regex engine (issue #640)

oxishark runs `matches` patterns with its own engine (`crates/oxishark-filter/src/regex.rs`), which compiles
the pattern to an NFA and simulates all threads in lock step. Evaluating one value therefore costs at most
`value length x program size` operations, whatever the pattern, so a hostile filter such as
`http.request.uri matches "(a*)*b"` cannot run away (it used to cost about 55 ms per value, 46 s for a
frame with 1000 values). There is no step budget and no silent "no match" on hard patterns; the answer is exact.

Limits:

- The compiled program may have at most 8192 instructions. Counted repeats are expanded, so
  `(a{1000}){1000}` is rejected when the filter is parsed ("pattern too large"); `[0-9]{1,1000}` is fine.
- Single repeat counts are at most 1000, groups nest at most 100 deep.
- Unsupported syntax (back-references, look-around, possessive quantifiers, Unicode classes) is rejected when
  the filter is parsed. The worst case for one frame is bounded by the program size times the bytes of all
  values of the field, added up over the patterns of the filter. A step takes about 6 ns: the
  `(a?){30}a{30}b` pattern (92 instructions) needs about 35 ms for a value of 60,000 `a`.
- No budget is shared by the patterns of a filter (#886): running out of it would make the answer wrong or
  dependent on the order of evaluation. Positions where no match can begin are passed over instead, so a value
  without any byte the pattern can start with costs one look per byte.

tshark 4.2.2 and 4.6.4 select the same frames for `(a?){30}a{30}`, `(a?){30}a{30}b`, `(.*a){12}x` and
`.*foo.*bar` on ten requests with a URI of 60,000 `a` or 30,000 `é`, in no more time than without a filter. Eight
times the same test joined with `xor` gives the exact answer on 4.6.4 in the same time; 4.2.2 cannot be compared, a
chain of three or more `xor` prints nothing there.

## UDP conversation fields (#622)

Observed with tshark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 on the synthetic and generated corpus
(`-T fields -e udp.stream -e udp.time_relative -e udp.time_delta -e udp.payload`).

- `udp.stream` numbers the UDP conversations from 0 in the order they appear, apart from the TCP
  numbering. A conversation is an address pair and a port pair; either direction is the same one.
- `udp.time_relative` is the time since the first datagram of the conversation, `udp.time_delta` the
  time since the previous one, both with nine decimals (`0.000000000` for the first).
- A UDP header quoted in an ICMP error looks the conversation up and creates it when it is new, and
  shows `udp.stream`, but shows neither time and does not move the conversation's clock.
- A datagram reassembled from IPv4 fragments is counted once, on the frame that completes it.
- `udp.payload` is every byte after the 8-byte header that the packet holds (not only the
  `udp.length` part). It is absent when there are none.
- The two times are absent when `udp.length` is 8 in 4.0 and 4.2 (a datagram without data); 4.4 and 4.6
  show them anyway. A zero length in IPv6 (a jumbogram) shows them.

## `-z dests,tree` and a quoted TCP header (#659)

Input: `corpus/generated/edge_seed1.pcap` and `-q -z dests,tree` with 4.0.17 and 4.2.x. An ICMPv4 error
quotes an IPv4 packet whose TCP header is shorter than 8 bytes (no sequence number). `-z ptype,tree`
counts the quote as TCP in every case. `-z dests,tree` counts it as `NONE` when the run has a filter
anywhere (a filter on that table or another one, or `-Y`), and as TCP when there is none: the TCP
row is 737 without a filter and 727 with `frame.number>1`. An IPv6 packet quoted in an ICMPv6 error
or in an ICMPv4 error is always TCP. 4.4 and 4.6 give the same `dests` and `ptype` rows with and
without a filter.

### JSON: a slash after `<`

Observed on 4.0.17, 4.2.6, 4.4.19 and 4.6.10: `-T json` and `-T ek` write a `/` that follows a `<` as `\/` (`a</b/c<<//z`
becomes `a<\/b/c<<\//z`); other slashes stay. It showed up for `dns.resp.name` (a name label `<` followed by `/`).

### TLS records and hello messages (#566)

Observed with tshark 4.2.2 and 4.6.10 (identical on both) on the captures in `corpus/synthetic/tls*.pcap`
(real `openssl s_server` / `s_client` handshakes on loopback) and on one-segment conversations built with
scapy (`tools/corpus/gen_tls_dissect.py`); command `-r f -o tcp.desegment_tcp_streams:FALSE -Y 'tcp.len>0' -T fields -e _ws.col.Protocol -e frame.protocols`.

- Ports TLS owns (443 and the others in the protocol table): the segment is `tls` whatever it holds. A first
  record with a content type 20 to 25 and a version 0x0300 to 0x0304 gives `tls.record.*` fields; any other
  payload (types 0 to 19, 26 to 255, versions such as 0x0305 or 0x0200) gives `tls` and no fields.
- Other ports: a segment is `tls` when its first record has content type 22 or 23, a version 0x0300 to 0x0303
  and a length of 1 to 0x47ff (18431; 0x4800 and 0 are refused; version 0x0304 is refused). A type 20 or 21 first
  record, or a version 0x0304, is `data`. The rule is the same for each segment (a garbage segment after a
  ClientHello is not `tls`), except that once the conversation has had one such segment, a later segment that
  starts with a record of the port rule above (an alert, say) is `tls` too. Source port 40000 hits another
  heuristic (SAP) in the test setup, so the captures avoid it.
- Records follow each other in a segment until one is not valid or does not end inside the segment (the rest
  is `tls.segment.data` only; 4.0.17 does not show that field at all).
- `tls.record.opaque_type` replaces `tls.record.content_type` for type 23 records once a ServerHello with the
  supported_versions extension 0x0304 was seen in the conversation, in the same segment too. Types 20, 21, 22 keep
  `content_type`. Type 24 in a TLS 1.3 conversation adds an expert info (not modelled).
- Handshake messages: `tls.handshake.type` and `.length` appear for the types 0 to 6, 8, 11 to 16, 20 to 25 and 67 that
  fit in the record; an unknown type, a message cut by the end of the record, or an encrypted record
  shows an empty `tls.handshake` (see "TLS handshake messages in detail").
- ClientHello: version, session id length (id only when not empty), cipher suites length, one
  `tls.handshake.ciphersuite` per suite, compression methods length and methods, extensions length, then per extension
  `extension.type` and `extension.len` and for server_name / ALPN / supported_versions their own fields. ServerHello: version,
  session id, one cipher suite and one compression method, extensions. In a ServerHello supported_versions has only
  `supported_version`. `-T fields` prints session ids as plain hex and versions and suites as `0x%04x`.
- Reassembly (`-o tcp.desegment_tcp_streams:TRUE`, `corpus/tls_reasm`): a record that runs past the end of a segment is
  held. The segment that starts it shows the complete records before it and `tls` in `frame.protocols`; the middle
  segments show only `tcp` (the `tls` layer stays while fewer than 5 bytes of the record header are known); the segment that
  completes it carries `tcp.reassembled.length` (the record size with its 5 byte header), `tcp.segment.count`,
  `tcp.segment` for every frame and `tcp.segments`, the fields of the record and of the records after it. Its
  hierarchy is `tls`, `tcp.segments`, and a second `tls` when bytes follow the reassembled record (4.6 has no
  `tcp.segments` row). Observed identical on 4.2.2 and 4.6.10 for segment sizes of 50 bytes and more.
- Without reassembly (`-o tcp.desegment_tcp_streams:FALSE`), a segment that begins in the middle of a record is shown as
  "Ignored Unknown Record" in the Info column and has no TLS fields. One effect on later segments was found (#617) with
  `corpus/tls_reasm/tls12_9443_split*.pcap` (port 9443, taken by the heuristic) on 4.2.2 and 4.6.x: when the ClientHello
  record is cut by the end of its segment, the server's handshake records after the client's ChangeCipherSpec (the
  NewSessionTicket) show as an encrypted handshake message (no `tls.handshake.type`), although the same ticket is
  decoded when the ClientHello is whole (segments of 210 bytes and more) and on port 443. Sweeping segment sizes 40 to
  720 on seven captures found no other difference on 4.2.2. Segments that start with text, such as `http/`
  (a mid-ClientHello ALPN name, `corpus` capture `tlsf_12_ecdhe_rsa.pcap` cut at 161 bytes), are not TLS (see the next
  section). Not modelled: 19 bytes and more of HTTP text hand the rest of the conversation to HTTP.
- With reassembly, when fewer than 5 bytes of a record header were held at the end of a segment, `tcp.reassembled.length`
  of the completing segment is the held bytes plus the whole segment (the next records included), not just the record
  (`tls12_9443_split194.pcap`, frame 12: 51, not 6) and that frame has no second `tls` layer in `frame.protocols`; the
  segment after a held header of fewer than 5 bytes also keeps the `tls` layer even when its bytes complete the header
  (`tls13_443_split5.pcap`, frame 84). Segments of 3, 5, 7 and 13 bytes match on 4.2.2 and 4.6.10 in fields and `-z io,phs`.
- With reassembly `-Y tls` selects the same frames as the `tls` rows of `-z io,phs` (#809, `tools/oracle/tls_protocols.py`):
  the segment where a record starts, the ones that come while fewer than 5 bytes of its header are known, and the one
  that completes it, not the segments in the middle. This holds on 4.2.2, 4.4.7 and 4.6.4, although `frame.protocols` of
  4.4.7 and 4.6.4 leaves `tls` out for a segment that shows no complete record (4.2.2 keeps it): for a record of 105 bytes cut
  at 40, 60 and 80 the four frames print `raw:ip:tcp:tls`, `raw:ip:tcp`, `raw:ip:tcp`, `raw:ip:tcp:tls` on 4.2.2 and
  `raw:ip:tcp` for the first three on the others, while `-Y tls` selects the first and the last on all three.
- The Elasticsearch mapping of `tls.handshake.session_id_length` is `short` although its glossary type is FT_UINT16.

### TLS records and lost or reordered segments (#819, #820, #823)

Observed with tshark 4.2.2, 4.4.7 and 4.6.4 on generated conversations (`tools/oracle/tls_segments.py`; `--show` prints them):
records of 0 to 200 bytes on port 443 and on port 9443, where only the heuristic finds TLS. Command: `-T fields -e frame.number
-e tcp.seq -e tcp.len -e tcp.segment -e tcp.reassembled.length -e tls.record.length`, and `-Y tls`. The releases agree unless noted.

- **Which segments TLS reads.** Once a conversation on port 9443 has had a segment the heuristic takes, every later segment
  goes to TLS, whatever it holds, with and without reassembly. Before that a segment of 1 to 4 bytes is not TLS.
- **Text is left alone.** A segment, or a reassembled piece, of 5 bytes and more that starts with four bytes of 0x20 to 0x7e is
  not TLS, on port 443 as well (each of the four positions was tried with all 256 values). A record followed by text in the
  same segment is still TLS.
- **Fewer than 5 bytes are always waited with**, whatever they are, at the start of a segment or behind a record: `01 02`, then
  30 bytes, gives a reassembled piece of 32 bytes with no TLS field.
- **The version of a record header is checked only until the first whole record.** `17 ff 01 00 05` and 5 bytes give no field at the
  start of a conversation, and `tls.record.length` 5 after a record of version 0x0303.
- **A lost segment** leaves its record waiting. The segments behind the hole are read by themselves: records of 100, 10, 100 and
  20 bytes, cut at 40, 80, 110, 150 and 200, without the segment 40 to 80. The segment 80 to 110 shows `tls`: it holds the end of
  the first record, which is not complete, and the header of the second one. The next segment completes the second record
  (`tcp.segment` lists these two, `tcp.reassembled.length` 15). A segment that lies inside the incomplete record shows `tcp` only. A
  segment that starts behind it is read from its first byte, and its bytes are no record.
- **A late segment** that fills the hole completes the old record: `tcp.segment` lists the frames in the order of their data
  (`4,6,5`). On 4.2.2 and 4.4.7 the analysis flags it, so it shows `tcp.reassembled.length` and `tcp.segment` and no TLS; 4.6.4
  shows the record too, and nothing of the bytes behind it. A flagged segment that belongs to no waiting record shows nothing. 4.6.4
  does read one that is marked out of order and not retransmission.
- **A repeated segment** of a waiting record is listed and counted. A repeat of the first segment is not, unless it is flagged and
  reaches past the end of the record. After a repeat while fewer than 5 bytes are held, the next segment is listed twice and does not
  complete anything (as with HTTP). A spurious retransmission counts like a segment that is not flagged.
- **A fast retransmission** that fills the hole of a waiting record completes it and shows it on all three releases (records of 60, 220 and
  95 bytes, bytes 80 to 180 lost and sent again behind three duplicate ACKs: `tls.record.length` 220, `tcp.reassembled.length`
  225), as it does for HTTP and DNS. When it also repeats the record behind that one, tshark up to 4.4 shows the first record only and
  oxishark both. One that belongs to no waiting record is read up to 4.4, and on 4.6 only when its data is new.
- **Reassembled data ends where the last whole record ended.** A later segment that starts before that point and reaches past it
  is looked at from that point on.
- Rare differences are left (#836). An SSL 2 header at the start of a conversation is not modelled (#796).

### TLS records that the capture cuts (#1290)

Observed with tshark 4.2.2, 4.4.19, 4.6.4 and 4.6.10 on generated conversations (`tools/oracle/tls_cuts.py`, 235,000 frames per release):
every kind of record cut at every byte, before and after the hellos and the ChangeCipherSpec, a handshake message over two records of which
one is cut, and whole sessions with some or all segments cut; `-T fields` with every `tls.*` field, `-Y tls` and `-Y _ws.short`, with and
without reassembly.

- **A cut segment is read by itself**, from its first byte, and nothing of it is kept for a later one. The size on the wire tells whether a
  record ends inside the segment; one that does is read up to the first missing byte, and there the chain ends in `_ws.short`. The
  fields read before that stay: a certificate that is cut still leaves the ServerHello in front of it, and `tls.record.*` of its own record.
  A record that goes on in the next segment is `tls.segment.data`, as far as it was captured, without `_ws.short`.
- With no byte captured the segment is not TLS. A cut record header is `_ws.short` when the bytes that are there can start a record
  (content type 20 to 25, then a known version), else the segment counts as bytes that are no record.
- **Application data** is shown only when all of it is there. A ChangeCipherSpec and an encrypted alert need one byte, an alert of two bytes both, a
  heartbeat its type and length; its payload stays when only the padding is cut.
- **Handshake records** of 16 bytes and more need five bytes, which tell whether they are encrypted; behind a ChangeCipherSpec one that begins as a
  hello needs six. A message needs its type and length. A ServerHello needs its version too, and when the message is long enough for
  extensions, the ones up to supported_versions: tshark looks for the version before it shows anything. From 4.4 on it does the same for a ClientHello,
  behind the type and length.
- 4.2.2 shows the fields of a ServerKeyExchange, a ClientKeyExchange and a TLS 1.2 ticket only when the whole message is there; from 4.4 on
  they are shown as far as they go, unless the cipher suite is not known.
- **A message over several records.** When the first piece was cut, the rest is waited for all the same, but the message is never shown, and what is
  behind it in its last record is not either. When a record behind that piece holds a whole message, tshark stops there ("Dissector bug" in
  the Info column). A cut later piece ends the waiting, unless what the message still needs is all there: then it is shown.
- **Text** of five to seven bytes out of eight and more on a port of TLS is `_ws.short` and not `data`.

Not modelled: an OCSP response that is cut (tshark shows the part of the tree that is there), and what a cut segment does to a record that already waits
for its end (1 to 10 of 10,000 frames of random conversations differ).

### Damaged TLS (#1298)

Swept with tshark 4.2.2, 4.4.19, 4.6.4 and 4.6.10 on generated conversations: every handshake message at every length after the
ServerHellos of seven cipher suites and of TLS 1.3, with nothing or another record behind it, and records of zero to a few bytes
(`tools/oracle/tls_cuts.py`, exact on all four: the `tls.*` fields, `-Y _ws.malformed` and `-z io,phs`).

- **An exception** (`_ws.malformed` below `tls` in `-z io,phs`) ends the segment: nothing behind it is shown. It comes when a field lies past the
  end of the segment, not of its message or record. A message that ends early is therefore read on in the record behind it. 4.6.10 alone
  keeps to the ClientHello message.
- **An empty record** (`17 03 03 00 00`, and types 20, 21, 22 and 24 too) is an exception when it is the last thing in its segment. It then has
  neither `tls.app_data` nor `tls.record.length.invalid`. With anything behind it, it is fine; types 20, 21 and 22 then have `tls.record.length.invalid`,
  and type 22 has a `tls.handshake` when a message waits for its next piece.
- **An expert item of the group "malformed"** makes `-Y _ws.malformed` match too, but it is not in `-z io,phs` and what follows is shown. In TLS these
  are `tls.malformed.buffer_too_small` and `tls.heartbeat_message.payload_length.invalid`. The other two items,
  `tls.malformed.vector_length` and `tls.malformed.trailing_data`, are not of that group.
- **Extensions that 4.0 does not know.** 24 (token binding), 35 (session ticket) and 65037 (encrypted ClientHello) show only their bytes as
  `tls.handshake.extension.data` in 4.0.17, `<MISSING>` without any, as an unknown extension does in every release.
- *Heartbeat.* The type and the length are read together before the type is shown, for unknown types too. In TLS 1.3 a heartbeat record is
  never read.
- *ServerKeyExchange with a curve.* When the message ends in front of the length of the point, nothing more is read. Otherwise the point and the
  signature are read past the end of the message.
- *Certificate URL.* Before 4.6.10 the length of the list counts entries, not bytes, so a well-formed message ends in an exception
  (or shows bytes of what follows).
- *Lists.* An odd byte at the end of `signature_algorithms` adds `tls.malformed.trailing_data`. `supported_groups` and
  `ech_outer_extensions` go on to the end of the extension before 4.6.10, and to the end of the list from then on.
- A ServerHello of no more than its version does not change the version of the connection.

Not modelled: the errors tshark finds inside certificates and OCSP responses (expert items of the BER dissector: a quarter of the
certificates and responses with one or two random bytes changed match only there), and an OCSP response whose extensions end early, which is `_ws.unreassembled`.

### TLS extensions that do not fit, and drafts of TLS 1.3 (#1269, #1305)

Swept with tshark 4.2.2, 4.4.19, 4.6.4 and 4.6.10 on generated hellos (`tools/oracle/tls_cuts.py`, part "extensions", exact on all four).

- *Drafts.* The versions `0x7f01` to `0x7fff`, `0xfb17` (23) and `0xfb1a` (26) are TLS 1.3. Up to draft 21 a ServerHello has no session id and no
  compression method. The packet list shows a ClientHello that offers a draft last as `TLS`.
- *`supported_versions` in a hello.* tshark looks for it up to the end of the message, whatever the length of the extension list says. An extension that
  ends behind the message does not count. In a ServerHello it gives the version only when the version of the hello itself is TLS 1.2 (from
  4.4 on also DTLS 1.2). The same condition holds for `tls.handshake.legacy_version` (4.4 and later); in a ClientHello only TLS 1.2 counts.
- *An unknown version* in a ServerHello settles nothing: the version of the records stays. The same goes for an unknown version at the end of the list
  of a ClientHello (packet list, 4.4 and later).
- *Lists that are longer than their extension.* ALPN and ALPS names and point formats are read on behind the extension, with
  `_ws.malformed` for the vector that does not fit. An empty name in `certificate_authorities` is malformed too.
- *JA4* names the highest offered version. SSL 2 is `s2` (`0x0002`), SSL 3 `s3`, `0x0100` is `s1`, DTLS `d1`, `d2`, `d3` (4.4 and later); any other
  is `00`. An offer of 0 does not count.
- An empty `tls.ech.enc` is shown as `<MISSING>`.

### TLS hello extensions, alerts, application data and key exchange messages (#618)

Observed with tshark 4.2.2 (and 4.4.19, 4.6.10 where said) on `corpus/synthetic/tls*.pcap` and `tlsf_*.pcap`
(`tools/corpus/gen_tls_dissect.py`, `gen_tls_fields.py`: real `openssl s_server` / `s_client` runs: ECDHE, DHE and RSA
key exchange, resumption with a ticket in TLS 1.2 and 1.3, a HelloRetryRequest, a client certificate, two alerts);
`-T fields` output.

- `tls.handshake.random` is the 32 bytes as plain hex. `random_time` (the first four bytes as a UTC time,
  `Jul 21, 2054 12:52:00.000000000 UTC`; 4.6.10 prints `2054-07-21T12:52:00.000000000+0000`) and `random_bytes` (the
  other 28) are only given for a ClientHello and a ServerHello below TLS 1.3. A ServerHello with the
  supported_versions extension 0x0304 (a HelloRetryRequest included) and the ClientHello that follows a
  HelloRetryRequest show `random` alone.
- Extensions with fields of their own: supported_groups (length, then each group as `0x%04x`), ec_point_formats (length,
  formats in decimal), signature_algorithms (length, each scheme as `0x%04x` in `sig_hash_alg`, with its two bytes in
  decimal in `sig_hash_hash` and `sig_hash_sig`), session_ticket (`<MISSING>` when empty on 4.2 and later), psk_key_exchange_modes,
  renegotiation_info (`extensions_reneg_info_len`), key_share (client: `client_length`, then per entry the group in
  decimal, `key_exchange_length`, `key_exchange`; server: the same for the one entry; a HelloRetryRequest has only
  `extensions_key_share_selected_group`) and pre_shared_key (identities length, identity length, identity, obfuscated
  ticket age, binders length and `binders`; a ServerHello has `psk.identity.selected`). Other extensions show the type and length.
- A ChangeCipherSpec record has `tls.change_cipher_spec` (shown as `1`). In TLS 1.3 it changes nothing: the
  ClientHello that follows a HelloRetryRequest and a compatibility ChangeCipherSpec is still read, so a
  ChangeCipherSpec only marks the direction as encrypted below TLS 1.3.
- An alert record has `tls.alert_message` (`1`); `level` and `desc` (decimal) only when the record is two bytes and not
  encrypted (20 bytes of 0x17 or an alert after a ChangeCipherSpec shows no level).
- A type 23 record has `tls.app_data` (hex) and `tls.app_data_proto` when a protocol is known: from the ALPN extension
  that a TLS 1.2 ServerHello answers (`h2`: `HyperText Transfer Protocol 2`, `http/1.1`: `Hypertext Transfer Protocol`),
  else from the port TLS runs on when it is one of the ports TLS owns (443: `Hypertext Transfer Protocol`, 465: `Simple Mail
  Transfer Protocol`, 993: `Internet Message Access Protocol`, ...; see `tls::port_app`). A ClientHello's ALPN list is not
  used and TLS 1.3 hides the server's choice; on ports found by the heuristic there is no label.
- ServerKeyExchange: the format follows the cipher suite of the ServerHello. ECDHE: `server_curve_type` (`0x03`),
  `server_named_curve`, `server_point_len`, `server_point`; DHE: `p_len`, `p`, `g_len`, `g`, `ys_len`, `ys`; both then (TLS 1.2
  only) `sig_hash_alg` with its halves, `sig_len`, `sig`. ClientKeyExchange: `client_point_len` and `client_point`
  (ECDHE), `yc_len` and `yc` (DHE) or `epms_len` and `epms` (RSA). CertificateRequest: `cert_types_count`, `cert_type`
  per type, (TLS 1.2) the signature scheme list, `dnames_len`, and per name `dname_len` and `dname`. CertificateVerify:
  `sig_hash_alg` (TLS 1.2), `client_cert_vrfy.sig_len` and `.sig`. NewSessionTicket (TLS 1.2): `session_ticket_lifetime_hint`,
  `session_ticket_length`, `session_ticket`.
- `tls.resumed` appears in the frame of the server's ChangeCipherSpec of a resumed TLS 1.2 session (see "TLS handshake
  messages in detail").

### TLS fingerprints: JA3, JA3S and JA4 (#732)

Input: `corpus/synthetic/tls_ja.pcap` (hand-built hellos, `tools/corpus/gen_tls_ja.py`) and the openssl captures of `corpus/synthetic`.
Command: `tshark -r tls_ja.pcap -T fields -e tls.handshake.ja3_full -e tls.handshake.ja3 -e tls.handshake.ja3s_full -e tls.handshake.ja3s -e tls.handshake.ja4 -e tls.handshake.ja4_r` on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10.
Observations:

- A `ClientHello` carries `ja3_full` (`version,ciphers,extensions,groups,point formats`, dash separated, decimal), `ja3` (its MD5, lower-case hex), `ja4` and `ja4_r`; a `ServerHello` carries `ja3s_full` (`version,cipher,extensions`) and `ja3s`. No JA4 for a `ServerHello`; 4.0.17 has no JA4 fields at all.
- GREASE values (both bytes equal, low nibbles `a`: `0a0a`, `1a1a` ... `fafa`) are left out of the client cipher suites, extension types, groups and (JA4) supported versions. The server cipher suite is kept even when it looks like GREASE (`1a1a` shows as `6682`); GREASE extension types are left out of the `ServerHello` list. The version is the hello version (771 even for TLS 1.3). Absent extensions give empty parts (`769,...,,,` for no extension list at all, and for an empty one).
- JA4 `a` part: `t`, the highest non-GREASE `supported_versions` value else the hello version (`0304` 13, `0303` 12, `0302` 11, `0301` 10, `0300` `s3`, `0200` `s2`, anything else `00`; a draft such as `7f1c` is the maximum and gives `00`), `d` with an SNI extension else `i`, the number of ciphers and of extensions (each 2 digits, GREASE left out, SNI and ALPN counted), then the first and last character of the first ALPN name (`00` without ALPN; when either end is not an ASCII letter or digit, the first and last hex digit of the whole name: `ff 61 62` gives `f2`; a single character `x` gives `xx`; case is kept: `H2`).
- `ja4_r` is `a_ciphers_extensions[_sigalgs]`: ciphers sorted as 4-digit hex joined by commas, extension types sorted (SNI `0000` and ALPN `0010` removed, duplicates kept), and the signature algorithms in packet order, the last part only when there are some. `ja4` is `a_` plus the first 12 hex digits of the SHA-256 of the cipher part and of the extension part (the extension part includes `_sigalgs`).
- Version differences: an empty list hashes to `e3b0c44298fc` (SHA-256 of the empty string) on 4.2.2 and 4.2.6 and to `000000000000` from 4.4.19; GREASE signature algorithms stay in `ja4_r` (`0403,4a4a,0804`) up to 4.4.19 and are removed on 4.6.10; 4.6.4 (CI) still keeps them and still hashes an empty list to zeros (4.6.0 to 4.6.3 and 4.6.5 to 4.6.9 were not checked; oxishark treats them like 4.6.4).

### TLS handshake messages in detail (#567)

Observed with tshark 4.2.2, 4.4.7 and 4.6.4 on `corpus/synthetic/tls_ext.pcap`, `tls_ext_server.pcap`, `tls_messages.pcap` and
`tls_hrr_ech.pcap` (hand-built, `tools/corpus/gen_tls_ext.py`), on the openssl captures `tlsf_*.pcap` (`tools/corpus/gen_tls_fields.py`) and on
generated conversations with one message each (every cipher suite, every extension type in every message, lengths off by one, messages
cut at any byte); commands `-T pdml` and `-T fields -e tls...`. In 88,000 frames of randomly damaged messages per release 99.9% agree
in every `tls.*` field (`tls.stream` aside, which counts on from a conversation that oxishark gives to HTTP: a ServerHello with
`http/1.1` and two line feeds behind it).

**Records and messages.**

- `tls.record` and `tls.handshake` are items without a value (`1` in `-T fields`), one per record and one per message.
- A record with a zero length (alert and ChangeCipherSpec) or above 18432 bytes adds `tls.record.length.invalid`. A record that goes on in the
  next segment shows its bytes so far as `tls.segment.data` (from 5 bytes on), and no record. Bytes that are no record add
  `tls.ignored_unknown_record`, unless they are text or the connection has not settled on TLS 1.0 to 1.2 (by a ServerHello or a record other
  than a ClientHello). In a settled connection, SSL 3.0 included, the version of a record is not looked at; before that, and in TLS 1.3, it
  has to be 0x0300 to 0x0304. Bytes that look like the start of a cut SSL 2 record are `tls.segment.data`: first byte 0x80 and third byte 1,
  and while the connection is not settled also a first byte above 0x80 and a third byte 0, 2 or 4 (sweep of 1752 segments in eight states). 4.4 and 4.6 also take record type 26.
- A handshake message may be spread over records (`openssl s_server -max_send_frag 512`, `tlsf_12_fragments.pcap`). Each piece shows an empty
  `tls.handshake`; the record that completes the message shows `tls.handshake.fragments`, a `tls.handshake.fragment` with the frame of
  each piece, `tls.handshake.fragment.count`, one more `tls.handshake` and the message, then the messages behind it. The header itself may
  be cut. Alerts and application data between the pieces do not matter.
- After a ChangeCipherSpec of the same side a handshake record of 16 bytes and more is encrypted: an empty `tls.handshake`. A shorter one
  is read. A record that starts with a ClientHello or ServerHello (version 0x0300 to 0x0304, message length below 1024), whole or its
  first part, is read too and ends the encrypted state of that side. All this holds from the next frame on: what follows the
  ChangeCipherSpec in its own frame is read, a hello of any length included, and ends nothing (2,864 scripted conversations, equal on
  4.2.2, 4.4.7 and 4.6.4).
- With or without a ChangeCipherSpec, a record of 16 bytes and more is taken for encrypted when its first message has an unknown type or
  a length of 64 KiB and more, and when its first five bytes are zero (an encrypted Finished whose nonce is the number of the record,
  as from Go programs). Four zero bytes and another one are a HelloRequest. An unknown message behind another one has no item.
- The side is known from the ClientHello, before that from the port that belongs to TLS. On other ports both directions count as the client
  until a ClientHello was read, which is why a cut ClientHello hides the server's messages (#617).
- An alert record of two bytes is always read, also after a ChangeCipherSpec.
- `tls.resumed` appears in the server's ChangeCipherSpec when no ServerHelloDone came since the ServerHello, by session id or by ticket. The
  session id itself does not matter (#1292): a ServerHello that returns the client's and goes on with a certificate resumes nothing (380
  frames, equal on 4.2.2, 4.4.19, 4.6.4 and 4.6.10).
- Heartbeat records (type 24): type 1 and 2 are read, any other type is a label. The payload length must leave 16 bytes of padding, else
  `tls.heartbeat_message.payload_length.invalid` appears and the rest of the record is the payload.
- 4.6 numbers the TLS conversations (`tls.stream`), and shows the number twice in a segment that ends a reassembled record and holds more.
- The random of a hello has its time and rest only while the connection is not known to use TLS 1.3 (a ServerHello that chose it, or early
  data in a ClientHello). From 4.4 on a hello with a supported_versions extension has the expert item `tls.handshake.legacy_version`.

**Lengths.** tshark reads the fields of a message from the whole data of the segment. A list or value with a length in front is checked:
no room for the length, or a length past the end of the structure, adds `tls.malformed.buffer_too_small` and ends the structure; a length
below the minimum of the specification adds `tls.malformed.vector_length`; bytes left over add `tls.malformed.trailing_data`. A field without such
a check reads the bytes behind its message, and only the end of the segment's data stops it ("Malformed Packet", nothing more is shown). The
parts of ServerKeyExchange and ClientKeyExchange are read without a check, except the signature.

**Extensions.** `T` is `tls.handshake.`; "known" means that there is no item for the bytes.

| Type | Fields | Where |
|---|---|---|
| 0 server_name | `T extensions_server_name*` | ClientHello |
| 1, 28 | `T max_fragment_length`, `tls.record_size_limit` | any |
| 3 trusted_ca_keys | `T trusted_ca.*` from 4.6, `T extension.data` before | any |
| 5, 17 status_request | `T extensions_status_request_*` (request); the answer in a TLS 1.3 Certificate | ClientHello, Certificate |
| 9, 19, 20 certificate types | `T cert_type.types_len`, `.types`, `.type` in a ClientHello, `.type` alone in an answer | hellos, EncryptedExtensions, Certificate |
| 12 srp | `T extensions_srp_len`, `T extensions_srp_username` | any |
| 13, 50 signature algorithms | `T sig_hash_alg*` | any |
| 34 delegated credentials | a list of schemes in a ClientHello (and from 4.6 in a CertificateRequest), else `T cred.*` | any |
| 15 heartbeat | `T extension.heartbeat.mode` | any |
| 18 timestamps | `tls.sct.*`; the time is `... UTC`, `...Z` from 4.6 | ServerHello, EncryptedExtensions, Certificate |
| 21 padding, 35 ticket | `T extensions_padding_data`, `T extensions.session_ticket` | any |
| 24 token binding | `tls.token_binding.*` | hellos |
| 27 compress_certificate | `tls.compress_certificate.algorithm*` | ClientHello, CertificateRequest |
| 41 pre_shared_key | identities and `T extensions.psk.binders`; 4.6 adds `T extensions.psk.binder*` for each | ClientHello |
| 42 early_data | known; `tls.early_data.max_early_data_size` in a ticket | |
| 44 cookie, 45 modes, 47 authorities | `T extensions.cookie*`, `tls.extension.psk_ke_mode*`, `T dnames_len`, ... | any |
| 51, 40 key_share | a list, one share, or `T extensions_key_share_selected_group` in a HelloRetryRequest | hellos |
| 13172 | `T extensions_npn_str_len`, `T extensions_npn` | any |
| 17513, 17613 (from 4.6) | `T extensions_alps_*` in a ClientHello, else known | |
| 64768 (from 4.6) | `T extensions_ech_outer_extensions*`, one more `T extension.type` per type | any |
| 65037 | `tls.ech.*`: outer hello, `tls.ech.confirmation` in a HelloRetryRequest, `tls.ech.retry_configs` in EncryptedExtensions | |
| 65281 | `T extensions_reneg_info_len`, and `T extensions_reneg_info` when not empty | any |
| 65486 | `tls.esni.*` and a key share | ClientHello |
| 14, 22, 23, 43 elsewhere, 46, 49, 53, 54 | known | |
| all others, GREASE included | `T extension.data`, `<MISSING>` when empty | |

A type that is known but has nothing to show in a message counts its bytes as left over. From 4.4 on every extension has an item
`tls.handshake.extension`.

**Other messages.** CertificateStatus (22): `T extensions_status_request_type`, `T ocsp_response_list_len` for type 2, `T ocsp_response_len`.
KeyUpdate: `T key_update.request_update`. Finished in the clear: `T verify_data`, without a value before 4.6. CompressedCertificate:
`tls.compress_certificate.*`. Type 67: `T npn_*`. The certificate URL message: `T cert_url*`. After a ServerHello that chose TLS 1.3 the
messages 4, 11 and 13 have their TLS 1.3 layout (`T certificate_request_context*`, `T session_ticket_age_add`, `T session_ticket_nonce*`).

**Key exchange by cipher suite.** RSA suites: a ServerKeyExchange shows `T modulus*`, `T exponent*` and a signature. Anonymous DH: no signature.
Fixed DH: only `T yc*` of the client. PSK and RSA-PSK: `T hint*`, `T identity*` (and `T epms*`); 4.2 shows the hint only when nothing
follows it. DHE-PSK and ECDHE-PSK: 4.2 shows nothing, 4.4 and 4.6 the hint and identity and then the DHE or ECDHE fields.

Not modelled: extension 48 (`oid_filters`) beyond its lengths, QUIC transport parameters (57), EC-JPAKE, and SSL 2
records.

### X.509 certificates (#733)

Input: `corpus/synthetic/tls_x509.pcap` (95 certificates: key algorithms, name attributes and string types, dates, every extension with
fields), `tls_x509_bad.pcap` and `tls_ocsp.pcap` (`tools/corpus/gen_tls_x509.py`), and once the 115 certificates of a system's store. Command:
`tshark -r tls_x509.pcap -T pdml` and `-T fields` with every field below. Same on 4.2.2, 4.4.7 and 4.6.4 unless it says otherwise.
4.0.17 has the same fields with the same values, except that every flag (`x509af.critical`, `x509ce.cA`, `x509ce.KeyUsage.*`,
`x509ce.ReasonFlags.*`) is `1` or `0` and not `True` or `False` (328 fields of TLS and certificates on 31 captures). It keeps a character that
UTF-8 cannot hold (half of a surrogate pair, a value above 0x10FFFF) as bytes; oxishark writes U+FFFD for it as the other releases do.

- `tls.handshake.certificate` is the DER element at the start of the certificate, header included, whatever the length before it says; if
  the segment ends inside that element nothing more of the segment is shown.
  That holds for tags of several bytes too (`1f 05 02 61 62` shows five bytes; tags of up to seven bytes tried) and for an indefinite length, which
  ends with the two zero bytes that belong to it (`30 80 02 01 05 00 00` shows seven bytes, nested ones likewise; without them
  the segment ends in the element). A primitive element with length byte `80` ends the segment (probes on 4.2.2, 4.4.7 and 4.6.4).
- **Hostile lists.** An element whose own length is longer than its entry covers the entries behind it, and each of those can do the same, so a
  list of six-byte certificates, authority names or OCSP responses that all go on to the end of the message takes room by the square of its
  size: for a capture of 70 KB that rule gives 2 GB of fields. In oxishark the elements of one segment may take, behind the ends of their entries,
  as many bytes as the segment has. After that an element ends with its entry: `tls.handshake.certificate` is then shorter than
  tshark's, and the fields of that certificate, name or response are left out.
- An item without a value of its own ends in `_element` (`1` in `-T fields`); a `SEQUENCE OF` and a `SET OF` show how many elements they
  have (`x509if.rdnSequence`, `x509af.extensions`, `x509ce.GeneralNames`), a `CHOICE` the number of the alternative (`x509af.notBefore` 0 for
  `UTCTime` and 1 for `GeneralizedTime`, `x509ce.GeneralName` the tag number, `x509sat.DirectoryString` 0 teletex, 1 printable, 2 universal, 3
  BMP, 4 UTF-8).
- The issuer counts its names in `x509if.rdnSequence`, the subject in `x509af.rdnSequence`. The version is the number in the certificate (2 for
  v3). `x509af.algorithm.id` comes three times: inner signature, key, outer signature.
- `x509af.utcTime` is text, `2025-01-01 00:00:00 (UTC)`; the seconds are left out if the certificate has none and an offset is copied
  (`(UTC+0130)`). One that does not decode is shown as it is up to 4.4 and not at all in 4.6. `x509af.generalizedTime` is an absolute time in the
  format of the release.
- Every bit string has `ber.bitstring.padding` before it, except the RSA key up to 4.4. Flags are `True` or `False` for all named bits.
- Key parameters are in `pkcs1.*` up to 4.4 and `pkixalgs.*` in 4.6 (`modulus`, `publicExponent`, `namedCurve`, the numbers of an explicit
  curve, RSASSA-PSS parameters). 4.6 adds `x509af.subjectPublicKey.rsa` and `.dsa`. The exponent is shown as a signed number of 32 bits.
- The type of an attribute's value follows its object identifier. A country, a serial number, a telephone number is only shown as a
  `PrintableString`, an e-mail address and a domain component only as an `IA5String`, a user id only as a `UTF8String`; the others are
  `DirectoryString`. A value of another type, and an unknown attribute, shows only its `x509if.oid`. 2.5.4.97 is known from 4.4 on.
- A `TeletexString` is read as ITU-T T.61: `0xe9` is `Ø`, an accent stands before its letter. Bytes above ASCII in the other one-byte types become
  U+FFFD. Texts end at the first zero byte, the teletex one does not.
- An address in a name is `x509ce.IPAddress.ipv4` or `.ipv6`; with a mask (8 or 32 bytes, name constraints) 4.2 shows nothing and later
  releases add `.ipv4_mask` or `.ipv6_mask`. Other sizes are `x509ce.IPAddress.unknown` from 4.4 on.
- The timestamps inside a certificate (1.3.6.1.4.1.11129.2.4.2) use the TLS fields `tls.sct.*` and `tls.handshake.sig_hash_*`, so these also appear
  on Certificate messages.
- A stapled response is dissected as `ocsp.*`; the certificates in it use the fields above and its extensions
  `pkix1explicit.id` (`pkix1explicit.oid` in 4.6). The names in a CertificateRequest have `x509if.RDNSequence_item` and what is
  below, without a count.
- The protocols `x509af`, `x509ce` and so on never match as a display filter by themselves (`-Y x509af` shows no frame), their fields do.
- oxishark leaves out: `ber.error.*` and `_ws.malformed`, Diffie-Hellman domain parameters, qualified certificate statements, Entrust's and
  Microsoft's security identifier extensions, X.400 and EDI names. It reads certificates only when one of the fields is asked for.
- Damaged certificates: with one or two random bytes changed in each of 2000 certificates, about 80% of the frames still agree in every
  field. The rest differ in how much is shown behind the damage: tshark resumes, or gives up on the segment, by rules that depend on where
  an element ends.

### Certificate protocols as filters (#901)

Input `corpus/synthetic/tlsf_12_clientcert.pcap` (17 frames, a Certificate message in frames 6 and 8 among others),
command `tshark -r <file> -Y <name>`, on tshark 4.0.17, 4.2.2, 4.2.6, 4.4.19, 4.6.4 and 4.6.10:

- `x509af`, `x509ce`, `x509if`, `x509sat`, `pkix1explicit` and `pkix1implicit` are accepted on all of them, exit code 0 and no
  frame selected, although `frame.protocols` of a frame with a Certificate message lists `x509sat`, `x509ce` and `pkcs-1`.
- `pkcs-1` is accepted (no frame) on 4.0, 4.2 and 4.4, and rejected on 4.6.4 and 4.6.10 with exit code 4 ("is not a valid
  protocol or protocol field").
- `-Y 'x509ce || tls'` selects the TLS frames and `-Y 'not x509sat'` selects all 17 frames, on every version.


## TLS Certificate message (#567)

Input: `corpus/synthetic/tlsf_12_clientcert.pcap` (real openssl handshake, TLS 1.2, a certificate in each direction).
Command: `tshark -r tlsf_12_clientcert.pcap -Y tls.handshake.type==11 -T fields -e tls.handshake.certificates_length -e tls.handshake.certificates -e tls.handshake.certificate_length -e tls.handshake.certificate -E occurrence=a`
Output: `394`, `1`, `391` and the 391 DER bytes as hex, in that order. The list length is the sum of the 3-byte length fields and the certificates (394 = 3 + 391). With several certificates the pair `certificate_length`, `certificate` repeats once per certificate. `tls.handshake.certificates` is a field without a value (prints `1`). The X.509 subtree under each certificate (`x509af.*`, `x509sat.*`, `x509ce.*`, `pkcs1.*`) and the extra protocol names in `frame.protocols` are not implemented yet.

## Port names at the ends of registry ranges (#748)

Observed with tshark 4.2.2 (`-Nt -T fields -e udp -e tcp -e sctp`) on a capture with one packet per
destination port 1-65535 for UDP, TCP and SCTP: the IANA registry lists x11 on the range 6000-6063 and
ircu on 6665-6669. tshark names only the two end ports of such a range: `Dst Port: x11 (6000)` and
`x11 (6063)` for UDP and TCP, `ircu (6665)` and `ircu (6669)` for TCP only. Ports inside the range
(6001, 6062, 6666-6668), the end ports on SCTP and UDP for ircu, and 6062 stay numeric (6064 is a separate registration, ndl-ahp-svc).

**4.4.19, 4.6.4 and 4.6.10** (`-N t -T fields -e _ws.col.Info`, the same capture) also name the ports inside: `x11(6001)`, and `ircu(6667)` for TCP. All releases
from 4.2.2 on print `urd` for TCP 465, `ipp` for TCP 631 and `nfs` for 2049, and no name for TCP 7151.

Whether the Info text has a name can depend on the packets before:

- **4.0.17** never names a port there.
- **4.2.2** names a TCP port only after a packet whose tree showed it: in the plain list never, with `-T fields` or `-Y` from the second packet with this port on.
- **4.4.19** keeps one entry for a port: one that came with UDP first stays a number in later TCP segments, and the other way round. In `corpus/detect/detect_seed2.pcap`
  port 8080 first comes with UDP (`52006 → http-alt(8080)`), and frame 47 is `51547 → 8080` of TCP.
- **4.6.4 and 4.6.10** name it always.

## Live capture (#51)

Observed with tshark and dumpcap 4.2.2 on Linux, as root, on `lo` and `eth0`, with UDP datagrams sent to one port and
`-f "udp port N"`; `tools/oracle/live.py` repeats most of it. The script gives the same result with 4.4.7 and 4.6.4
apart from what [differs between releases](#live-capture-differences-between-releases).

**Messages.** All on standard error, after a warning about root:

- `Capturing on 'Loopback: lo'` at the start; two interfaces are `'Loopback: lo' and 'any'`, standard input is `'-'`.
- `N packets captured` (`1 packet captured`) at the end, also with `-q`. With `-Q` neither line is printed. With `-Y` the
  number is that of the packets which pass the filter: `-c 5 -Y "frame.number==1"` says `1 packet captured`.
- `N packets dropped from lo` before it, once per interface that lost packets. dumpcap reports the same as
  `Packets received/dropped on interface 'Loopback: lo': 13/2 (...)`. On `lo` a lost packet counts twice.
- A failure has dumpcap's text with `tshark:` in front (`There is no device named "nosuch".`, then
  `(No such device exists)`), `0 packets captured`, and exit code 1. The header of `-E header=y` and the `[]` of `-T json`
  are still printed, and `-w` leaves no file. A wrong interface number (`There is no interface with that adapter
  index`) or `-y` name (`The specified data link type "NOPE" isn't valid`) comes before all other lines.
- tshark exits with 255 and `Child dumpcap process died: Killed` when dumpcap is killed with SIGKILL, and with 0 when
  dumpcap gets SIGTERM or SIGINT.

**Options.**

- `-i` takes the next argument as its value even when that starts with a dash (`-i -a`: no device named `-a`).
- A first argument that is no option starts the capture filter, and everything after it belongs to it
  (`udp port 9 -e frame.len` is one invalid filter). Together with `-f`: exit code 1.
- `-f`, `-s` and so on before the first `-i` are the default for every interface; after an `-i` they belong to it
  (`-i lo -i any -f X` filters only `any`). A filter at the end of the line applies to all interfaces.
- `-a packets:N` is a second `-c`: the smaller number ends the capture, and of several `-a packets` the last one counts.
  It works with `-r` too. `-a duration:` takes decimals; `x` counts as 0 and `5x` as 5.
  With 4.2.2 and 4.6.4 `duration: 0.1`, `duration:0.1 ` (spaces), `duration:1:2` and `duration:0x1` end the capture after 0.1 s and 1 s,
  and with `duration:inf` and `duration:nan` it still ran after 8 s. oxishark refuses all of these (`isn't a number`, exit code 1) and
  takes `+1`, `.5`, `1.` and `1e0` as tshark does.
- `-a filesize`, `-b filesize` and `-b files` are read as unsigned: `-1` "isn't a decimal number", 4294967295 is accepted
  and 4294967296 "is too large (greater than -1)". The other numbers may have a sign and end at 2147483647.
- `-b nametimenum:2` puts the time before the number in the names of the files (`x_20261224012849_00001.pcapng`). dumpcap's
  `-h` does not list it.
- Exit code 1 with a message of its own: `-2`; `-Y` with `-w`; `-w` in a format other than pcap and pcapng; `-a filesize`,
  `-a files` or `-b` without `-w`; `-b` with `-w -`; `-b files` without another condition.
- `-y` takes the names that libpcap knows without `DLT_`, in any case. With libpcap 1.10.4 those are 152 (`EN10MB`, `en10mb`, `DOCSIS`);
  `NOPE`, `DLT_EN10MB`, `1` and an empty name give `The specified data link type "NOPE" isn't valid` and exit code 1, also
  with `-r`, whether the file exists or not. oxishark has that list for `-r`; with `-i` it leaves the check to dumpcap.
- With `-r`: `-i`, `-s`, `-p`, `-I`, `-B` and a valid `-y` are ignored, and so is an `-f` after an `-i`, which belongs to that
  interface. An `-f` before the first `-i` or without any, `-L`, `-b`, `-a files` and `-a duration` give exit code 1.
- `-r file -a filesize:N` is not ignored: tshark stops early. N counts bytes here, not kB, and is compared with the place
  where a packet's record begins in the (decompressed) capture. The first record that begins at byte N or later is the last one read.
  With 60-byte packets in a pcap file (records at 24, 100, 176, ...) `filesize:24` prints 1 packet, 25 to 100 print 2, 101 to 176
  print 3 and 1000 prints 14, also from `.gz` and from standard input. The last of several values counts, `-Y` does not
  matter, and with `-2 -R` only packets that the read filter keeps can be the last one. The same in 4.2.2, 4.4.7 and 4.6.4.
- Without `-i` tshark captures on the first interface that is not loopback. oxishark asks for `-i` instead.
- `-D` lists dumpcap's interfaces and then tshark's own extcap programs. `-L` lists the default interface without
  `-i`; an interface that cannot be opened gives exit code 5.

**End of the capture.** SIGINT, SIGTERM and SIGHUP end it with exit code 0, and all packets up to then are printed.
SIGUSR1 kills tshark. When the reader of its output goes away, tshark notices at the next row, exits with code 2,
and its dumpcap stays until the next packet that passes the capture filter; oxishark stops both at once. If
the front end itself is killed with SIGKILL, dumpcap ends at its next packet for both programs.
An interface that goes down during the capture ends nothing.

- A SIGHUP that is ignored when tshark starts (`nohup`, `trap '' HUP`) stays ignored; SIGINT and SIGTERM end the
  capture even when they were ignored.
- dumpcap forgets a SIGTERM that arrives in a short moment of its start, and goes on capturing: 4 of 180 runs that got one signal
  within 24 ms of their start. oxishark repeats the signal every 0.5 s until dumpcap has ended.
- When nobody reads the output and the pipe is full, one SIGINT does not end tshark. A second one ends `-w -` with exit code 1
  (`could not be closed: Interrupted system call`), and not a capture that prints rows. oxishark ends both at the second signal,
  with exit code 2, and tables or logs that are printed after the capture at the third one.

**Files.** With `-w` the Interface Statistics Block that dumpcap writes at the end is in the file, while `tshark -r file -w
copy` drops it. The mode is 0600, or 0640 with `-g`. Files of `-b` are `name_00001_YYYYMMDDhhmmss.ext`.

- `-F pcap` with several interfaces (`-i lo -i lo`) or with a pcapng capture on `-i -` writes pcapng without a word.
- `-w` to a file that cannot be made prints `Capturing on ...`, `The file to which the capture would be saved ("no/such/dir")
  could not be opened: No such file or directory.` and `0 packets captured`, and gives exit code 1. An existing file is replaced;
  oxishark refuses that with the same words and exit code 2.
- With `-r`, `-w no/such/dir` says `The path to the file "no/such/dir" doesn't exist.` with exit code 2 (4.2.2, 4.4.7) or 9 (4.6.4).

**Time to the first row.** A single datagram on a quiet `lo` appears 120 ms after it was sent, in `tshark -l` as in
`oxishark -l`; without `-l` oxishark adds its 200 ms output window.

### Live capture: differences between releases

Observed with 4.2.2, 4.4.7 and 4.6.4 on `lo`:

| Command | 4.2.2 | 4.4.7 | 4.6.4 |
| --- | --- | --- | --- |
| `-F pcap -w x` | pcap with microseconds | pcap with nanoseconds (`nsecpcap`) | as 4.4.7 |
| `-F nsecpcap -w x` | exit code 1, only pcap or pcapng | written | as 4.4.7 |
| `-F snoop -w x` | `Live captures can only be saved in pcap or pcapng format.` | the same, then the list of the two formats | as 4.4.7 |
| `-b bogus:1` | ignored (oxishark refuses it) | `Invalid or unknown -b arg "bogus"` | as 4.4.7 |
| `-a files:0`, `-b packets:-1` and other wrong numbers | one line, what is wrong with the number | as 4.2.2 | a second line, `Invalid or unknown -a flag "files"` |
| `-i -` | `Capturing on '-'` | `Capturing on 'Standard input'` | as 4.4.7 |
| `dumpcap -P` | no message | `'-P' is deprecated; use '-F pcap' to set the output format to pcap.` tshark does not show it | as 4.4.7 |
| `-w x.gz` | not compressed | `Writing to compressed output is not supported for live captures`, exit code 1 | gzip |

oxishark asks dumpcap for the format, so `-F pcap` has the time stamps that the installed dumpcap writes. With the 4.4
profile it writes `x.gz` with gzip, as with the 4.6 one, instead of refusing it.

## `-T fields`: control bytes BEL to CR in a string value (#686, #835)

Observation: a DNS TXT string `x<byte>y` for each byte, `tshark -n -r FILE -T fields -e dns.txt | od -c`
(tshark 4.0.17, 4.2.2, 4.2.6, 4.4.19, 4.6.10). Tab, LF and CR are written as `\t \n \r` by every release.
BS and FF are written as `\b` and `\f` by every release. BEL (7) is written as the raw byte by 4.0.17,
4.2.2 and 4.2.6 and as `\a` by 4.4.19 and 4.6.10. VT (11) is written as the raw byte by 4.0.17 only
and as `\v` by the others. Bytes 1 to 6 and 14 to 31 are written raw by all of them. The oracle
normalisation of these controls in `tools/oracle/tshark_table.py` still hides the difference.
The escaping was observed on `dns.txt` only and is assumed to apply to every string field.

## Ethernet padding after an XNS IDP packet (#794)

Observation (tshark 4.2.2 only; 4.6.4 shows the same on the corpus frame): for EtherType 0x0600 the length at
bytes 2 and 3 of the payload counts the whole IDP datagram, header included, and ends the packet. The bytes
after it are split as for IPv4: zero padding up to the 60 byte minimum (`eth.padding`), then `eth.trailer`, and the
last four bytes of a frame of 64 bytes or more are `eth.fcs`. A length of 0 or one that exceeds the frame leaves
no padding, trailer or FCS. The 4.2.2 rule that a non-zero byte inside the padding window turns the whole tail
into a trailer applies as well.

For the malformed filter, the [4.2.2 observation in #726](https://github.com/vchernoy/oxishark/issues/726#issuecomment-8100085011)
includes frame 14 of `corpus/synthetic/link_fields.pcap`. Reproduce with
`tshark -nr corpus/synthetic/link_fields.pcap -Y 'frame.number == 14 and _ws.malformed' -T fields -e frame.number`
(expected `14`). The 100 payload bytes are all zero, including the IDP length.
[Xerox Internet Transport Protocols, section 3](https://bitsavers.org/pdf/xerox/xns/standards/XSIS_028112-Internet_Transport_Protocols_198112.pdf#page=31)
defines a 30-byte header. The reported TShark result covers a zero length. The filter uses the
specification for the lower bound and leaves trailer extraction unchanged.

## An ICMP error that quotes a whole first IPv4 fragment (#888, #693)

Observed on tshark 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 with `tools/oracle/icmp.py` (every version alike). When the copy
quoted inside an ICMP error has "more fragments" set, offset 0 and all its bytes are captured (the quoted `ip.len` fits the quote),
tshark does not dissect the upper layer (with `-o ip.defragment:FALSE` it does, as for any other quote): the chain ends `ip:data`, for UDP, TCP, ICMP and other protocols alike, so `udp.srcport`,
`tcp.srcport` and the like are absent. The protocol hierarchy statistics do not count that data. Once the quote is cut short (4 or
20 bytes missing) the transport header is dissected as for any other quote. The quote of a non-first fragment shows no upper layer
either, as before.

### Bare protocol filters over the whole corpus (#43)

Observation (`tools/oracle/presence.py`: every protocol that `frame.protocols` lists, compared with `-Y <protocol>` frame by frame on `corpus/synthetic`, `generated`, `loopback` and `tls_reasm`): on 4.2.2, 4.2.6, 4.4.19, 4.6.4 and 4.6.10 oxishark and tshark select the same frames for every protocol that oxishark knows, apart from three known gaps: `http` in seven or eleven cut or quoted segments of `edge_seed*` (#264), `tls` on data that is not TLS on a TLS port (#796), and `udp` on the ICMP error that completes a fragmented datagram (#934). The differences are pinned per release with their exact frames in `tools/oracle/presence.py`, and an entry that no longer differs fails the script. tshark 4.0.17 is not part of this oracle: its DNS heuristic is weaker (see the UDP section, #1030); `edge_seed1` and `edge_seed2` agree with it frame by frame for `-Y dns`.

### The time in `geninfo` of `-T pdml` (#1428)

The `value` of the `timestamp` in `geninfo` is a signed 32-bit number of seconds with tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10: from 2038-01-19 03:14:08 UTC on it is negative (`-2147483648.000005000`, at 2^32 - 1 s `-1.000005000`), and the fraction stays positive. `oxishark` writes the same; `show` is the true date in both.

`show` is in the local time, with the name of the zone: with `TZ=EST5` it is `Nov 14, 2023 17:13:20.000000000 EST` for 1700000000, on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 in the same form (only `frame.time` has another one from 4.6 on). A packet without a time has the moment 0 there (#1478; `tools/oracle/time_fields.py` compares both attributes in eleven zones).

With an empty `TZ` the name depends on the machine: the C library looks for a zone file `Universal`. Where there is one, tshark writes `UTC`, and where there is none (as on the CI machine), `Universal`. `oxishark` always writes `UTC`.

## TLCP records (#1317)

Observed on tshark 4.2.2, 4.2.6, 4.4.19 and 4.6.10 with `corpus/synthetic/tls_tlcp.pcap` (port 443) and `tls_tlcp_port.pcap` (port 5001, after a three-way handshake), made by `tools/corpus/gen_tls_ext.py`: a record with version `0x0101` (TLCP, GB/T 38636: the record format of TLS, cipher suites such as `0xe013`) is dissected as `tls` on a TLS port and, once the conversation has started with a handshake or application data record of that version, on any other port too (as for the versions SSL 3.0 to TLS 1.2). `tls.record.version` and `tls.handshake.version` are `0x0101`; the protocol column says `TLCP`, and the hello, `Certificate`, `ServerKeyExchange`, `ServerHelloDone`, `ClientKeyExchange`, `ChangeCipherSpec`, alert and application data records show the same fields as for TLS 1.2. JA3 has the version 257 and JA4 the version `00`. A later record of another version (`0x0303`) in the same conversation is still a record. tshark 4.0.17 names the protocol `GMTLSv1` instead of `TLCP`.

## Ports of 4.0 and of early 4.6 (#1475)

`tools/oracle/scan_protocols.py` (three payloads on every port) and DNS-shaped datagrams of seven lengths on every UDP port, each as destination and as source port:

- tshark 4.0.17 has no dissector on TCP 9, 631, 3200, 5201, 7000, 7680, 9389, 16321, 30013, 30015, 34980, 40000 and 48898, and on UDP 9, 902, 4937, 5201, 17224, 17225, 21105, 21106, 34962 and 34980; 4.2.2 has. A DNS message on such a UDP port is `dns` on 4.0.17. Only 4.0.17 has `bgp` on TCP 179, `zebra` on 2600 and `woww` on 8085.
- tshark 4.6.4 has none on TCP 34980 and 48898 and on UDP 34962 and 34980; 4.2.2, 4.4.19 and 4.6.10 have. TCP 7000 is `uci` on 4.6.4 and `gryphon` on the other three.
- UDP 500 is `isakmp` only for a datagram of 28 bytes and more, the length of its header, on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10. A shorter DNS message there is `dns`.

## `frame.protocols` (#1241)

Observed with tshark 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 on the tracked captures and the generated ones
(`tools/oracle/frame_protocols.py`), `tshark -n -T fields -e frame.protocols`.

- The value is the chain of protocols, outermost first, joined by `:`. It has no `frame` in front and
  never an exception (`_ws.short`, `_ws.malformed`) or `tcp.segments`.
- It names layers that `-z io,phs` has no node for: `ethertype` behind `eth`, `sll` and every VLAN tag
  (`eth:ethertype:vlan:ethertype:ip`), `llc` instead of it for an 802.3 length, the IPv6 extension headers
  (`ipv6:ipv6.hopopts`, `ipv6.fraghdr`), the packet that an ICMP error quotes (`icmp:ip:tcp`) and the
  data of an echo (`icmp:data`, `icmpv6:data`).
- An IPv4 header whose quote has version 6 lists both (`icmp:ip:ipv6`).
- Releases differ where a dissector is chosen by the data itself (`dtls`, `mbudp`, `modbus`, `iperf3`,
  `http2`, `ardp` in `corpus/detect` and `corpus/generated/edge_seed1.pcap`): for the same frame 4.0, 4.2,
  4.4 and 4.6 name other protocols. oxishark marks these frames (below).

oxishark computes the value from the protocol chain and the layers it lists besides. It puts `[oxishark] `
in front of the value (as the columns of the packet list do) and notes the number of such frames on
standard error when tshark may list other layers: data that another dissector may take, the body of an
HTTP message, several messages in one segment, the protocols of a certificate, a datagram put together
from fragments, ICMP messages other than an echo (their quote and data are not all known yet), from 4.4 on
a payload that a dissector may want more of (`tcp:data`, `tcp:tls` without a record), and from 4.6 the data
of an echo, and a TLS record on a TCP port that another dissector is registered for. There tshark 4.0 to 4.6
often shows the record as `tcp` alone (`tcp:tds:tls` on 1433 now and then), and not as `tcp:tls`: a
record with no handshake in the frame (application data, an alert) on almost every such port, a complete
ClientHello, ServerHello or certificate on many (for instance 43, 79, 389, 1433, 3268, 4840, 5222, 5672).
Which ports and which records differ by release and by the bytes, and the list is not complete in
any release. oxishark marks by the port table, not by the exact behaviour: every `tcp:tls` on a port
of the `tcp.port` table of `tshark -G decodes` (4.0.17 to 5.0.1, other than TLS's own ports; 576
ports, see `tools/oracle/tcp_decode_ports.py`) and every one with no handshake in the frame. Either
port of the frame counts, so a client-side ephemeral port that is in the table (for instance 40000 or
one of 30000 to 30200) marks a TLS record on 443 as well (606 of the 37,490 frames of the corpora).
The packet list has the same difference, unmarked: #1588. Without the mark the value was equal to
tshark's on every frame of the captures that `python3 tools/oracle/frame_protocols.py` reads (the
corpora, the generated captures and synthetic ones), on 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10.
That is what was measured, not a proof: a frame of another kind of traffic may still differ without
the mark. tshark 5.0.1 was swept by hand (`tools/oracle/frame_protocols.py` does not run on it). In
`-T json -e frame.protocols` a marked value is written with the mark
(`"[oxishark] eth:..."`). About half of the frames have no mark (52% on 4.2.2, 49% on 4.4 and 48%
on 4.6; the corpora hold many random payloads), and 71% of the frames of ordinary captures on 4.2.2
(64% on 4.6). On 4.0 only 6% (19% of the ordinary ones) have none: the list of 4.0 is marked more
often (its lines are not all known), and the marks of the layers follow the list.

## Display filters on fields that `-e` emits (#1548)

`tools/oracle/filter_emitted.py` compares the frames that `-Y` selects on tshark and on oxishark for every field of `crates/oxishark-filter/src/emitted.txt` (presence, `!`, `not`, `==`, `!=`, `contains`, `matches`, `in`, `any`, `all`, and comparisons of times), on the tracked corpora. Observations on tshark 4.2.2:

- A bytes field (`tls.handshake.random`, `x509af.serialNumber`) takes a literal of colon-separated hexadecimal bytes; `contains` takes bytes and `matches` a regular expression over the bytes.
- An absolute time field (`x509ce.notBefore`, `ocsp.thisUpdate`, `dns.rrsig.signature_expiration`) takes a quoted date, the same forms as `frame.time`: `"2025-01-01T00:00:00Z"`, `"2025-01-01 00:00:00"`, `"Jan 1, 2025 00:00:00 UTC"`, and the epoch seconds unquoted. Dates before 1970 or after 2038 are ordered in an odd way (#1561).
- An OID field (`x509af.algorithm.id`) refuses a quoted dotted literal ("ASN.1 object identifier cannot be converted from a string"), refuses `matches`, and takes an unquoted dotted literal (#1556).
