# Find DNS replies for names that do not exist

Which client asked for names that did not exist?
[Open the built-in DNS errors exercise](https://oxishark.org/?exercise=nxdomain).
Choose **Start DNS errors**, then **Apply · NXDOMAIN replies**. The exercise applies
`dns.flags.rcode == 3 && dns.flags.response == 1` to the 16 packets.
Open **Explain the answer** to jump to a reply or see the CLI command for its selection.

| Reply frame | Query frame | Client | Requested name |
| --- | --- | --- | --- |
| 4 | 3 | `10.0.0.5` | `wwww.example.com` |
| 8 | 7 | `10.0.0.5` | `nosuchhost.example.org` |
| 16 | 15 | `10.0.0.5` | `_ldap._tcp.example.invalid` |

The four w's in the first name matter. Compare frame 2, where
`www.example.com` succeeds. Code 3 means NXDOMAIN. A successful reply
with no answers, a server failure and a refusal have different codes.

## Reproduce the packet list

Each row is a reply, so its destination (`ip.dst`) is the client in this capture.
`dns.response_to` identifies the matching query frame. It can be blank if the
capture starts after the query. To reproduce all four columns, run the command
below from the repository root with the tools on PATH. For a separate download, save
[nxdomain.pcap](../web/examples/nxdomain.pcap) and replace the capture path in each command.

```sh
oxishark -r web/examples/nxdomain.pcap -Y 'dns.flags.rcode == 3 && dns.flags.response == 1' -T fields -E separator=, -e frame.number -e dns.response_to -e ip.dst -e dns.qry.name
```

## Why does Alerts show one notice?

Clear the packet filter. Open **Alerts**, choose **Whole input** under
**Frames used** and use the default built-in rules with no custom rules.
One client receives NXDOMAIN for three distinct names. The built-in rule
requires more than 2 distinct names in 60 seconds. Select the single
`DNS::NXDOMAIN_Storm` notice to see the three query and reply pairs
(frames 3, 4, 7, 8, 15 and 16). Reproduce it with `builtin.rules`.

```sh
oxiwatch -r web/examples/nxdomain.pcap --rules crates/oxiwatch/rules/builtin.rules --stdout --log notice
```

The example rule requires more than 20 distinct names in 60 seconds.
It has the same name but produces no notice on this capture. Run it separately
with `examples.rules`. In the browser, return to **Alerts** and expand **Rules**.
Turn on **example / DNS::NXDOMAIN_Storm**. The built-in notice stays visible
until you turn off **built-in / DNS::NXDOMAIN_Storm**.

```sh
oxiwatch -r web/examples/nxdomain.pcap --rules crates/oxiwatch/rules/examples.rules --stdout --log notice
```

Restore the built-in rule and turn off the example before testing the filter.
Try `dns.flags.response == 0`. **Whole input** still counts the replies.
**Frames matching the filter** recomputes the logs from requests alone,
so the notice disappears. Both OxiWatch commands use the whole capture.
The low threshold helps demonstrate the rule on a short trace. A typo
or a misconfigured search domain can also trigger it. Check the names and the client’s
configuration before treating this as an incident.

Next, [export the three replies as JSON](guide-json.md).
