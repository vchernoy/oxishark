# DRAFT, not submitted: MPTCP option with Length 2 throws an exception and hides everything above TCP

Status: draft written while comparing oxishark with tshark. **Nothing has been sent to the
Wireshark tracker.** Check against current master before filing.

## Summary

A TCP segment that carries a Multipath TCP option (kind 30) whose length byte is 2 (kind and
length only, no subtype byte) makes `dissect_tcpopt_mptcp()` read one byte past the option.
The read throws, the frame is shown as `[Malformed Packet: MPTCP]` and the TCP payload is never
passed to the next dissector. The option is not covered by the length checks that the generic
option loop (`tcp_dissect_options()`) and most other option dissectors apply (they add an
`ei_tcp_opt_len_invalid` / `tcp_option_len_check()` note and carry on).

## Versions

| tshark | result |
|---|---|
| 4.2.2 | reproduces |
| 4.6.10 (`TShark (Wireshark) 4.6.10.`) | reproduces |
| master (source read on 2026-12, `epan/dissectors/packet-tcp.c`, `dissect_tcpopt_mptcp()`) | the code is unchanged: `subtype = tvb_get_uint8(tvb, offset) >> 4;` with `offset == 2` and no check of `optlen` |

Only the source of master was read, it was not built or run.

## Reproduce

File: `001-tcp-mptcp-short-option.pcap` (one Ethernet/IPv4/TCP frame, 58 bytes, 24 byte TCP
header, options `1e 02 01 01` = MPTCP with length 2, then two NOPs).

```
tshark -r 001-tcp-mptcp-short-option.pcap
tshark -r 001-tcp-mptcp-short-option.pcap -T fields -e _ws.malformed -e _ws.expert.message
```

Actual (4.6.10):

```
    1   0.000000     10.0.0.1 -> 10.0.0.2     MPTCP 58 40000 -> 80 [ACK] Seq=1 Ack=1 Win=100 Len=0[Malformed Packet]
```

`_ws.malformed` is set (`[Malformed Packet: MPTCP]`, "Malformed Packet (Exception occurred)").

Expected: the same treatment as other options with a bad length, for example an expert note
"option length should be at least 3" on the option, and the rest of the segment (the payload,
for example an HTTP request on port 80) dissected normally.

## Why it matters

A single bogus option on one segment turns the whole frame into a Malformed Packet and the
payload of the segment is not dissected at all. Tools that compare dissections (such as
oxishark) and users looking at fuzzed traffic see data disappear because of an option that is
only 2 bytes long.

## Notes

The same happens for subtypes that read fixed fields past the end of a short option (for
example MP_JOIN, MP_FAIL, MP_FASTCLOSE with a short length); the length 2 case is the simplest
to reproduce because the subtype itself is outside the option.
