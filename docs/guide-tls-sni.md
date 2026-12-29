# Read the server name in a TLS ClientHello

Which names did the clients send before encrypted application traffic
began? [Open the TLS handshake exercise](https://oxishark.org/?exercise=tls).
Choose **Start TLS handshake**, then **Apply · ClientHello messages**.
This applies `tls.handshake.type == 1` to the built-in sample.
With the packet list focused, press **Enter** to select the first row
and **Down Arrow** to move to the next.
Look for `tls.handshake.extensions_server_name` in the packet details.

| Frame | Server Name Indication (SNI) |
| --- | --- |
| 4 | `example.com` |
| 21 | `www.example.org` |

To reproduce the two rows from the repository root with oxishark on PATH,
run the command below. If you download [tls.pcap](../web/examples/tls.pcap),
substitute its local path after `-r`.

```sh
oxishark -r web/examples/tls.pcap -Y 'tls.handshake.type == 1' -T fields -E separator=, -e frame.number -e tls.handshake.extensions_server_name
```

## Did the server select HTTP/2?

In this sample, SNI identifies the host the client requested. To check the protocol,
look for `tls.handshake.extensions_alpn_str` (Application-Layer Protocol
Negotiation, or ALPN). Both connections use `127.0.0.1` at each end, so
use the TCP ports to tell the endpoints apart.

1. Choose **Apply · HTTP/2 offers**. In frame 4 the client on port
   `42070` offers `h2` (HTTP/2) to port `443`. An offer alone does not
   establish which protocol the server chose.
2. Choose **Apply · Visible HTTP/2 selections**. In frame 6 the TLS 1.2
   server replies from port `443` to `42070` with `h2`. This confirms the
   selection without revealing any HTTP requests.
3. Compare **ClientHello messages** and **ServerHello messages**.
   The other client, on port `42082`, offers only `http/1.1` in frame 21.
   Its server replies in frame 23. TLS 1.3 carries the ALPN choice in
   encrypted extensions, so this ServerHello cannot confirm a selection.

List every visible ALPN value and its direction from the repository root:

```sh
oxishark -r web/examples/tls.pcap -Y tls.handshake.extensions_alpn_str -T fields -E separator=, -e frame.number -e tcp.srcport -e tcp.dstport -e tls.handshake.extensions_alpn_str
```

The columns are frame, source port, destination port and protocol. Frame 23
does not appear because the filter requires a visible ALPN value.

```text
4,42070,443,h2
6,443,42070,h2
21,42082,443,http/1.1
```

## What if the name is missing?

First look for the ClientHello. A capture started mid-connection can
miss it. A client can omit SNI, and an incomplete handshake may prevent
decoding it. With Encrypted ClientHello, a visible outer name can differ
from the protected inner name. Neither a visible name nor its absence
establishes which URL was requested. The filter does not decrypt traffic.
