# Find DNS replies for names that do not exist

Which queries failed because the name did not exist?
[Open the built-in DNS errors exercise](https://oxishark.org/?exercise=nxdomain).
Choose **Start DNS errors**, then **Apply · NXDOMAIN replies**. The exercise applies
`dns.flags.rcode == 3 && dns.flags.response == 1` to the 16 packets.
Open **Explain the answer** to jump to a reply or see the CLI command for its selection.

| Reply frame | Query frame | Requested name |
| --- | --- | --- |
| 4 | 3 | `wwww.example.com` |
| 8 | 7 | `nosuchhost.example.org` |
| 16 | 15 | `_ldap._tcp.example.invalid` |

The four w's in the first name matter. Compare frame 2, where
`www.example.com` succeeds. Code 3 means NXDOMAIN. A successful reply
with no answers, a server failure and a refusal have different codes.

## Reproduce the packet list

The exercise command prints frame numbers. To include the names too, run the command
below from the repository root with the tools on PATH. For a separate download, save
[nxdomain.pcap](../web/examples/nxdomain.pcap) and replace the capture path in each command.

```sh
oxishark -r web/examples/nxdomain.pcap -Y 'dns.flags.rcode == 3 && dns.flags.response == 1' -T fields -E separator=, -e frame.number -e dns.qry.name
```

## Why does Alerts show one notice?

Clear the packet filter. Open **Alerts**, choose **Whole input** under
**Frames used** and use the default built-in rules with no custom rules.
One client receives NXDOMAIN for three distinct names in 60 seconds.
That exceeds the example threshold of two. Select the single
`DNS::NXDOMAIN_Storm` notice to see the three query and reply pairs
(frames 3, 4, 7, 8, 15 and 16).

```sh
oxiwatch -r web/examples/nxdomain.pcap --rules crates/oxiwatch/rules/builtin.rules --stdout --log notice
```

Try `dns.flags.response == 0`. **Whole input** still counts the replies.
**Frames matching the filter** recomputes the logs from requests alone,
so the notice disappears. The command above uses the whole capture.
The low threshold helps demonstrate the rule on a short trace. A typo
or a misconfigured search domain can also trigger it. Check the names and the client’s
configuration before treating this as an incident.

Next, [export the three replies as JSON](guide-json.md).
