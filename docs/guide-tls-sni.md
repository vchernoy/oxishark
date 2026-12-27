# Read the server name in a TLS ClientHello

Which names did the clients send before encrypted application traffic
began? Choose **TLS handshake** in the analyzer or download
[tls.pcap](../web/examples/tls.pcap). In **Packets**, apply
`tls.handshake.type == 1`. Select each ClientHello and look for
`tls.handshake.extensions_server_name` in the packet details.

| Frame | Server Name Indication (SNI) |
| --- | --- |
| 4 | `example.com` |
| 21 | `www.example.org` |

To reproduce the two rows from the repository root with oxishark on PATH,
run the command below. For a downloaded file, substitute its local path.

```sh
oxishark -r web/examples/tls.pcap -Y 'tls.handshake.type == 1' -T fields -E separator=, -e frame.number -e tls.handshake.extensions_server_name
```

## What if the name is missing?

First look for the ClientHello. A capture started mid-connection can
miss it. A client can omit SNI, and an incomplete handshake may prevent
decoding it. With Encrypted ClientHello, a visible outer name can differ
from the protected inner name. Neither a visible name nor its absence
establishes which URL was requested. The filter does not decrypt traffic.
