# When TCP history does not fit

To follow a TCP conversation oxishark remembers it: stream number, first sequence numbers, segments
not acknowledged yet, the part of a message seen so far. tshark keeps all of it until the end of the
capture. oxishark keeps a limited amount, so a huge capture does not use up the memory. When the
limit is reached, the conversations seen longest ago are forgotten (evicted). A later packet of a
forgotten conversation starts a new one.

The rows of an export look normal, so oxishark says it on the standard error, once, after the
output: how many conversations (and other items, see the end of this page) it forgot and which
fields can be incomplete. The standard output and the exit status are the same as without the
message. `-Q` silences the message.

```text
oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; ...
```

The count is of forgotten items, not of changed rows; a run that reads only fields of the packet
itself (`frame.*`, addresses, ports, flags) forgets nothing and prints nothing. A run with nothing
forgotten is quiet and does not read the capture a second time: the check is five counters read at
the end (1,000,000 packets of the example below: 0.9 s and 13 MiB with and without the option).

For automation, `--ox-strict` makes a run that forgot something exit with status **20** after it
wrote all its output (rows already streamed to a pipe stay written):

```sh
OXISHARK_MAX_FLOWS=1 oxishark --ox-strict -r tcp_eviction.pcap -T fields -e tcp.stream -e http.host
echo $?    # 20; with OXISHARK_MAX_FLOWS=2 or 0: 0 and no message
```

Without the option the exit status is the one it always was. Real failures keep their own status
and win: a read error or a capture cut short (2, or 14 when imitating tshark 4.6), a write error, a
bad option. In those cases the message is still printed when something was forgotten before the
failure, and the failure status is returned, never 20. A reader that closes the pipe early (`| head`)
is not a failure of the run: the status stays what it is without the option (0), also never 20. A run
that stops with one of its own fatal errors before the end of the capture (too many address
mappings) may omit the message. `-2` (two passes) refuses the fields
that need conversation tracking, so it cannot lose history; there is nothing to report for it. The same works for a capture read from a
pipe (`-r -`), where a second run is not possible. To see the counts without the rows, ask
`oxishark summary` with the same limits:

```sh
oxishark summary big.pcap | jq .lost_state
```

- `flow_evictions` and `lost_state.tcp_conversations` are `0`: no TCP conversation was forgotten.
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
| `tcp.time_relative`, `tcp.time_delta` | Counted from the first packet after the eviction, which shows 0. |
| `tcp.window_size` | As sent: the window scale of the handshake is forgotten. |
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

## Other forgotten state

`flow_evictions` covers TCP conversations. The same message and `oxishark summary` (`lost_state`)
also count what the other bounded memories dropped
([#799](https://github.com/vchernoy/oxishark/issues/799)); each number counts dropped items, not
changed rows:

- **`pending_pings`**: echo requests waiting for a reply, dropped at `OXISHARK_MAX_FLOWS`. The reply
  then has no `icmp.resp_to` and `icmp.resptime`.
- **`pending_dns`**: DNS queries without an answer when the table of transactions
  (`OXISHARK_MAX_FLOWS`) is emptied. The answer then has no `dns.response_to` and `dns.time`.
- **`udp_conversations`**: UDP conversations forgotten when the table of about a million is
  emptied; `udp.stream` starts new numbers. The limit is fixed.
- **`ip_datagrams`** (the export message only, not `summary`, which does not reassemble IP
  fragments): unfinished IPv4 and IPv6 datagrams dropped at 4,096 datagrams, 32 MiB or 524,288
  fragments, fixed. The datagrams started first are dropped; one that alone holds over 1 MiB or 65,536
  fragments goes before them.
- **One HTTP message:** it is given up when its headers are longer than 256 KiB, and `tcp.segment`
  lists at most 65,536 segments. Both are fixed and not counted. A body or a chunk may have any length.

The browser uses the default limits. When any of these five counts is nonzero, a warning
above the packet table lists the affected categories and how many items were discarded.
The counts apply to the whole capture, even when you filter it. They are recomputed when
you reopen a saved copy. A separate warning reports a file that ends mid-packet.
For larger TCP histories, rerun the query in the CLI with the limits described above.

`python3 tools/oracle/eviction.py` checks this page's example, including the comparison with tshark;
CI runs it on every change.
