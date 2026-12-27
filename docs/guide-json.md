# Export selected packet fields as JSON

How can a script read just the frame number and queried name for the
three [NXDOMAIN replies](guide-nxdomain.md)? Use the **DNS errors**
example, [nxdomain.pcap](../web/examples/nxdomain.pcap).

From the repository root with oxishark on PATH, run the following
command. For a downloaded file, replace the path after `-r`. Append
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
