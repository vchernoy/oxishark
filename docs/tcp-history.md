# When TCP history does not fit

To follow a TCP conversation oxishark remembers it: stream number, first sequence numbers, segments
not acknowledged yet, the part of a message seen so far. tshark keeps all of it until the end of the
capture. oxishark keeps a limited amount, so a huge capture does not use up the memory. When the
limit is reached, the conversations seen longest ago are forgotten (evicted). A later packet of a
forgotten conversation starts a new one.

An export does not say that this happened: its rows and exit status look normal. Ask with
`oxishark summary` and the same limits:

```sh
oxishark summary big.pcap | jq .flow_evictions
```

- `0`: no TCP conversation was forgotten.
- Anything else: the export can differ from tshark's in the fields listed below. Run both commands
  again with more room.

```sh
export OXISHARK_MAX_FLOWS=1000000       # conversations; default 100,000
export OXISHARK_MAX_SEGMENTS=20000000   # unacknowledged segments in all of them; default 2,000,000
export OXISHARK_MAX_REASM_BYTES=1073741824  # bytes of unfinished messages; default 64 MiB
```

`0` removes one of these three limits; memory then grows with the capture, as in tshark. What a conversation costs is
in [benchmarks.md](benchmarks.md).

The number counts forgotten conversations, not changed rows. A conversation that sends nothing more
after it was forgotten changes nothing.

## A small example

[tcp_eviction.pcap](samples/tcp_eviction.pcap) has 10 packets of two conversations. A sends the first
half of an HTTP request, B opens, then A sends the second half and gets its answer.

```sh
export OXISHARK_MAX_FLOWS=1    # room for one conversation; then try 2
oxishark summary tcp_eviction.pcap | jq .flow_evictions
oxishark -r tcp_eviction.pcap -T fields -e frame.number -e tcp.stream -e tcp.seq \
  -e tcp.analysis.initial_rtt -e http.host -e http.response.code
```

With room for one conversation the first command prints `2`: B pushes A out, and A pushes B out when
it comes back. With room for two it prints `0`, and the rows are the same as tshark's.

| Packet | Room for one: stream, seq, host | Room for two, and tshark: stream, seq, host |
|---|---|---|
| 1 to 4, A opens and sends the first half | 0, handshake seen | 0, handshake seen |
| 5 to 7, B opens | 1, handshake seen | 1, handshake seen |
| 8, A sends the second half | **2**, 1, **no host** | 0, 34, `a.example` |
| 9, the answer | **2**, 1, status 200 | 0, 1, status 200 |
| 10, A acknowledges | **2**, **9** | 0, 42 |

The request of A disappears from the first export: its first half was forgotten, and the second half
alone is not a request. The round trip of the handshake (`tcp.analysis.initial_rtt`) is empty from
packet 8 on.

## Which fields depend on history

| Fields | After an eviction |
|---|---|
| `tcp.stream` | One conversation gets a second number. Numbers stay unique. |
| `tcp.seq`, `tcp.ack`, `tcp.nxtseq` | Counted from the first packet after the eviction. |
| `tcp.analysis.*` | Missing or different: a retransmission or a lost segment is judged only against what came after. |
| `tcp.segment*`, `tcp.reassembled.*` | Missing for a message that began before. |
| `http.*`, `dns.*` over TCP, `tls.*` | Missing for a message that began before. |

The same holds for filters on these fields and for reports built on them: `-z conv,tcp` lists one
conversation twice, `-z follow,tcp` stops at the eviction, and `summary` counts a new stream.

Everything read from the packet alone stays the same: `frame.*`, addresses, ports, `tcp.seq_raw`,
`tcp.ack_raw`, `tcp.flags`, `tcp.len`, and everything over UDP except the fields that pair packets.

## Not an eviction

- **The file is cut short.** The export itself fails: a message on standard error and a non-zero exit
  status (2, or 14 when imitating tshark 4.6).
- **Packets are missing from the capture.** `tcp.analysis.lost_segment` marks the gap; `summary`
  lists it under `events` and `flow_evictions` stays 0.

## Limits of the counter

`flow_evictions` covers TCP conversations. Other memories have limits too, and nothing counts them yet
([#799](https://github.com/vchernoy/oxishark/issues/799)):

- **Pairs of packets:** pings and DNS queries that wait for an answer (`icmp.resp_to`,
  `dns.response_to`). `OXISHARK_MAX_FLOWS` limits each of the two.
- **UDP conversations** (`udp.stream`): about a million, fixed.
- **Unfinished IP fragments** (IPv4 and IPv6): 4,096 datagrams, 32 MiB or 524,288 fragments, fixed. The datagrams
  started first are dropped; one that alone holds over 1 MiB or 65,536 fragments goes before them.
- **One HTTP message:** it is given up when its headers or a single chunk are longer than 256 KiB
  ([#810](https://github.com/vchernoy/oxishark/issues/810)), and `tcp.segment` lists at most 65,536
  segments. Both are fixed.

The web page uses the default limits and does not show the counter.

`python3 tools/oracle/eviction.py` checks this page's example, including the comparison with tshark;
CI runs it on every change.
