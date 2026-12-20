# DRAFT, not submitted: DNS A record with RDLENGTH other than 4 shows an address built from the following record

Status: draft written while comparing oxishark with tshark. **Nothing has been sent to the
Wireshark tracker.** Check against current master before filing.

## Summary

For an `A` record of class `IN` the DNS dissector reads four bytes at the start of the record
data whatever RDLENGTH says. With RDLENGTH 2 the address field is made of the two data bytes and
the first two bytes of the next resource record (here a compression pointer), and it is shown
as a plausible `dns.a` value. The dissector continues correctly at `data offset + RDLENGTH`, so
the invented address is the only symptom: no expert note, no malformed flag.

## Versions

| tshark | result |
|---|---|
| 4.2.2 | reproduces |
| 4.6.10 (`TShark (Wireshark) 4.6.10.`) | reproduces |
| master (source read, `epan/dissectors/packet-dns.c`, `case DNS_T_A:` / `case DNS_C_IN:`) | code looks the same: `tvb_ip_to_str(pinfo->pool, tvb, cur_offset)` and `proto_tree_add_item(rr_tree, hf_dns_a, tvb, cur_offset, 4, ...)` with no comparison against `data_len` |

Only the source of master was read, it was not built or run.

## Reproduce

File: `002-dns-a-record-short-rdlength.pcap` (one UDP DNS response from port 53, 145 bytes; two
answers for `www.example.com`: the first `A` record has RDLENGTH 2 and data `01 02`, the second
is a normal one with `03 04 05 06`).

```
tshark -r 002-dns-a-record-short-rdlength.pcap -T fields -e dns.a -e dns.resp.len
```

Actual (4.6.10):

```
1.2.192.12,3.4.5.6	2,4
```

`1.2.192.12` is `01 02` from the record followed by `c0 0c` (the name pointer of the next
record). `dns.resp.len` of the same record says 2.

Expected: either no `dns.a` for the first record and an expert note ("bad RDLENGTH for an A
record", as the dissector already does for some other types), or `dns.a` only when
RDLENGTH is 4.

## Why it matters

A field value that cannot come from the packet's record is shown as if it did; filters such as
`dns.a == 1.2.192.12` match packets that contain no such address. The bytes of the neighbouring
record also leak into name resolution (`dns_pkt_addr_resolution`).
