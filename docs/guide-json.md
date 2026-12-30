# Export selected packet fields as JSON

How can a script read just the frame number and queried name for the
three [NXDOMAIN replies](guide-nxdomain.md)?

[Preview the selection in the DNS errors exercise](https://oxishark.org/?exercise=nxdomain).
Choose **Start DNS errors**, then **Apply · NXDOMAIN replies**.
Select frame 4 and look for `dns.qry.name` in the packet details.
The exercise command prints frame numbers.

To export both fields as JSON, run the command below from the repository
root with oxishark on PATH. If you download [nxdomain.pcap](../web/examples/nxdomain.pcap),
substitute its local path after `-r`. Append
`> replies.json` to save the output to a new file.

```sh
oxishark -r web/examples/nxdomain.pcap -Y 'dns.flags.rcode == 3 && dns.flags.response == 1' -T json -e frame.number -e dns.qry.name
```

## Read the result

Expect a JSON array of three packet objects. Read `_source.layers`
in each object. The first packet contains these layers.

```json
{
  "frame.number": ["4"],
  "dns.qry.name": ["wwww.example.com"]
}
```

The remaining frame numbers are `"8"` and `"16"`, paired with
`nosuchhost.example.org` and `_ldap._tcp.example.invalid`.
Access the dotted names as literal keys. Each present field holds an array
of strings, even for a single number. A missing field can be absent, and
a repeated field can have several values. Keep all values when that matters.

This command selects explicit fields. The browser's table JSON uses
column names directly on each row. A reader for that download needs
a different path to the values.
