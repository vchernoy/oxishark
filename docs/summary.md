# Capture summary v1

Run `oxishark summary <file|->` to read a capture once and emit one compact
JSON object. Standard input is `-`. Check the exit status before using the
result: a capture that ends in the middle of a packet, or whose metadata is
damaged, is still summarised (what was read), but the message on standard
error and the status are the same as `-T fields` gives for such a capture:
2 (14 when imitating tshark 4.6) for a cut or damaged capture, and 3 when it
was damaged before the first packet (2 when imitating 4.0). No packet
payloads, hostnames or application text are included.

```sh
oxishark summary corpus/loopback/http_keepalive.pcap | jq .capture
oxishark summary corpus/synthetic/tcp_back_ooo.pcap | jq '.events[]'
oxishark -nr corpus/synthetic/tcp_back_ooo.pcap -Y 'frame.number == 4' \
  -T fields -e frame.number -e tcp.stream -e tcp.analysis.lost_segment
```

The first capture has 24 frames, 2172 wire bytes and two TCP streams
with 12 frames each. In the second capture frame 4 is flagged for a
sequence gap. A gap can reflect capture loss. It does not prove loss
on the network.

## Contract

`schema_version` is the string `"1"`. Readers should ignore additional
properties. Breaking changes require a different version. Counts, stream
IDs and one-based frame numbers are JSON integers. Times are decimal
strings of nanoseconds to avoid precision loss in JavaScript.

- `capture` contains `frames`, `wire_bytes` (sum of reported lengths),
  `captured_bytes` (sum of available packet bytes), `min_epoch_ns`,
  `max_epoch_ns` and `duration_ns`. Duration is maximum minus minimum
  even for a reordered capture. All three times are null with no frames.
- `tcp_streams` lists the first 100 distinct stream IDs in ascending order.
  Each entry contains `stream`, `first_frame`, `last_frame`, `frames`,
  `wire_bytes`, `src` and `dst`. The endpoints refer to the first observed
  direction, in address:port or [IPv6]:port notation (empty if unavailable).
  Counts include both directions. `omitted_tcp_frames` counts frames with
  a stream ID outside this list. Frames without IDs still contribute to
  capture totals.
- `udp_conversations` lists the first 100 distinct unordered IP address
  and port pairs, in order of first observation. Each entry contains
  `first_frame`, `last_frame`, `frames`, `wire_bytes`, `src` and `dst`, with
  the same first-observed direction as TCP. It uses UDP conversation tap
  events with IP defragmentation off, so quoted packets in ICMP errors are
  excluded. Port reuse does not start a new conversation. The separate
  `omitted_udp_datagrams` count includes each event outside this list.
- `events` lists the first 100 observed flags in frame order, even for
  omitted streams. Each contains `frame`, `stream` and `field`. A frame
  can have multiple flags, in the following order under `tcp.analysis.`
  — `retransmission`, `fast_retransmission`, `spurious_retransmission`,
  `out_of_order`, `lost_segment`, `duplicate_ack`, `zero_window`.
  `event_count` includes omitted events. Analysis follows `OXISHARK_COMPAT`.
  Delay thresholds and TLS diagnostics are outside v1.
- `truncated` indicates any list exceeded its budget. It says nothing
  about the capture snap length. `flow_evictions` separately reports
  evictions from the existing bounded flow tracker. `lost_state` breaks down what the bounded
  memories dropped: `tcp_conversations` (the same number), `pending_pings`, `pending_dns` and
  `udp_conversations`, each a count of dropped items. Evictions can split
  streams or affect analysis: [tcp-history.md](tcp-history.md) has an example,
  the fields concerned and how to give it more room. The summary keeps counting retained IDs
  and capture totals after reaching the list limits.
