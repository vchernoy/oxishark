# Name resolution (#52, #705)

OxiShark resolves names offline, from tables built into the binary and the web page. It never
queries DNS, reads system hosts files or downloads anything at run time.

| Letter | What it names | Default | Source |
|---|---|---|---|
| `m` | MAC addresses | on | IEEE Registration Authority listings |
| `t` | TCP, UDP, SCTP and DCCP ports | off | IANA port registry |
| `n` | IP addresses | off | `-H` hosts files, pcapng name blocks, captured DNS with `d` |
| `d` | IP addresses from DNS answers in the capture | (with `n`) | the capture itself |
| `N`, `g`, `v` | external resolvers, geolocation, VLAN names | off | accepted, change nothing |

`-n` turns everything off; `-N` turns on exactly the letters it lists, and the last `-n` or
`-N` wins, as in tshark.

In the web page, **View → Resolve names** offers the same three sources (MAC vendors on by
default, port names, DNS names from the capture); see [the browser guide](wasm.md#resolve-names-705).

## MAC names

A resolved MAC address is printed the way tshark prints it:

- `ff:ff:ff:ff:ff:ff` is `Broadcast`.
- IPv4 multicast (`01:00:5e`, RFC 1112) is `IPv4mcast_` and the group bytes after the prefix
  without their leading zero bytes: `01:00:5e:00:00:fb` is `IPv4mcast_fb`,
  `01:00:5e:7f:ff:fa` is `IPv4mcast_7f:ff:fa`.
- IPv6 multicast (`33:33`, RFC 2464) is `IPv6mcast_` and the four group bytes the same way:
  `33:33:00:00:00:02` is `IPv6mcast_02`, `33:33:ff:00:00:0a` is `IPv6mcast_ff:00:00:0a`.
- Any other address with the locally administered bit clear is looked up in the 36-bit
  (MA-S and IAB), 28-bit (MA-M) and 24-bit (MA-L) blocks, longest first, with the group bit
  ignored. A hit prints the vendor label, `_` and the last three bytes:
  `00:50:56:ab:cd:ef` is `VMware_ab:cd:ef`, also for MA-M and MA-S blocks. A block registered
  as "Private" stays numeric, and so do locally administered and unregistered addresses.

The vendor label is derived from the IEEE organization name by fixed rules
(`short` in `tools/names/generate.py`): text in parentheses and full stops are removed; words
are runs of letters, digits, `&` and `@`; a name written entirely in capitals is changed to
title case; a leading "The" or one of the place names Beijing, Chengdu, Guangdong, Hangzhou,
Shanghai, Shenzhen or Wuhan is dropped; later legal forms and generic words (Inc, Corp, Ltd,
GmbH, Co, LLC, Systems, of, ...) are dropped; the words are joined and cut to 12 characters.
"PCS Systemtechnik GmbH" becomes `PCSSystemtec`, "REALTEK SEMICONDUCTOR CORP." becomes
`RealtekSemic`.

### Differences from tshark

tshark ships its own vendor data. Comparing `eth.src_resolved` for one address in every
block of the IEEE listings used here (46 524 blocks) with tshark 4.2.2: 31 626 labels are
identical (68%), 690 addresses are numeric only in tshark and 130 only in OxiShark, and
14 078 labels differ. Most differences are tshark's own spellings, for example `Cisco` and
`Intel` where IEEE registers "Cisco Systems, Inc" and "Intel Corporate", or blocks that
tshark's data assigns to another organization. These are not copied. Notable cases:

- `00:00:00` (all-zero MAC addresses in loopback captures) is registered to Xerox, so
  OxiShark prints `Xerox_00:00:00` where tshark prints `00:00:00_00:00:00`.
- tshark names some individual multicast addresses (`33:33:00:00:00:00` as
  `IPv6-Neighbor-Discovery`, `01:00:0c:cc:cc:cc` as `CDP/VTP/DTP/PAgP/UDLD`,
  `01:80:c2:00:00:00` as a spanning tree address) from its own well-known address data.
  OxiShark has only the broadcast and IP multicast rules above, so these print as
  `IPv6mcast_00` or a vendor label.
- `eth.src.oui_resolved` (the full organization name) is not provided; the full names would
  add about 650 kB.

`tools/oracle/name_resolution.py` compares the repository captures and a synthetic set of
broadcast, multicast and local addresses and ports under the default, `-n`, `-Nm`, `-Nt`,
`-Nmt`, `-N mtd` and both orders of `-Nm` and `-n`, mapping only the labels listed in its
`DATA` table. It matches tshark 4.2.2 and 4.6.4. For a dozen vendor blocks it only reports how
many labels are equal, because tshark's vendor data changes between releases.

## Port names

`-N t` names a port with the first service name the IANA registry lists for that single port
and transport. Ranges are skipped except x11 (6000-6063, TCP and UDP) and ircu (6665-6669, TCP), of which tshark
4.2.2 names the two end ports, and 4.4.19, 4.6.4 and 4.6.10 all. The registry changes: 4.2.2 has another name, or none, for 42 ports, such
as `compressnet` for 2 and no name for 11434 (`ollama`), 4.6.4 for 14 and 4.4.19 for 4. The names follow the release of `OXISHARK_COMPAT`, and those of
all 65 535 TCP, UDP and SCTP ports are equal on 4.2.2, 4.4.19, 4.6.4 and 4.6.10 (`tools/oracle/name_resolution.py`). One thing is different: 4.4 has one
entry for a port, so a port that came with UDP first has no name in TCP. Text summaries keep numeric ports in Info, as tshark does.

## Sources and terms

- IEEE Registration Authority public listings: MA-L
  (<https://standards-oui.ieee.org/oui/oui.csv>), MA-M (`oui28/mam.csv`), MA-S
  (`oui36/oui36.csv`) and IAB (`iab/iab.csv`). IEEE does not assert copyright in the
  listings or restrict their distribution.
- IANA Service Name and Transport Protocol Port Number Registry
  (<https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv>).
  IANA registries are published for unrestricted use.

Regenerate both tables with:

```bash
python3 tools/names/generate.py
```

The script downloads the files above and writes `crates/oxishark-core/src/names/oui_data.rs`
and `services_data.rs`, each with its sources and SHA-256 digests in the header. `--ieee-dir`
and `--iana-csv` read local copies instead.

The tables in the repository were generated in a sandbox that could not reach
standards-oui.ieee.org or www.iana.org: the IEEE files are the unchanged copies in the
Ubuntu `ieee-data` package (listing of 2022-08-27), and the port names come from the npm
package port-numbers 8.0.42 (compiled from the IANA registry, November 2026) with
`--port-numbers-json`, plus `--iana-order` with the npm package service-names-port-numbers
2.0.0 (a full 2015 copy of the registry rows) to restore IANA's first name where port-numbers
keeps a later alias. Running the script with network access replaces them with the
registries' own files.

port-numbers is distributed under this license:

```text
Copyright (c) silverwind
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

service-names-port-numbers is distributed under the MIT license (author: kapetan).

## Size

The vendor table adds about 460 kB to the binaries (150 kB of prefixes and 310 kB of
labels) and the port table about 85 kB, both stored as compact byte strings and decoded on
first use. They are not decoded while resolution is off. In the Wasm module of the web page
they add about 560 kB (1.72 MB to 2.28 MB when it was added), 320 kB gzipped (596 kB to 913 kB).
