# Drafts of upstream bug reports

Findings where oxishark has to copy something that looks like a tshark/Wireshark defect and the
behaviour still reproduces on the newest 4.6.x release available when these were written
(4.6.10). They are **drafts**: nothing here was submitted to the Wireshark tracker or anywhere
else. Each file says which versions it was checked on, gives the exact command and the expected
and the actual output, and has a tiny capture next to it.

| Draft | Capture | Versions |
|---|---|---|
| [001 MPTCP option with Length 2 throws](001-tcp-mptcp-short-option.md) | `001-tcp-mptcp-short-option.pcap` | 4.2.2, 4.6.10 |
| [002 DNS A record with RDLENGTH != 4 shows a made-up address](002-dns-a-record-short-rdlength.md) | `002-dns-a-record-short-rdlength.pcap` | 4.2.2, 4.6.10 |

## Other defects that were found (not filed; check current master first)

The same comparison hit these in 4.6.10; they are expected to change in a later 4.6.x or 4.8
release (not yet confirmed by running a newer build). oxishark copies the released behaviour.

- DNS `TXT` record: when the strings add up to more than RDLENGTH, reading goes on past the
  record, so everything after it is lost.
- DNS bitstring labels (`\[x...]`) are not counted in the name's length, so the name shown is
  cut to the length of the plain labels (or empty, which then throws).
- DNS compression pointer whose target is 4 bytes past the pointer's start is reported as a
  loop (`<Name contains a pointer that loops>`).
- A TCP SACK option shorter than 10 bytes: the D-SACK code reads eight bytes that are not there
  and throws, which hides everything above TCP.
- `tshark -r file -a filesize:N` stops after the first packet whose record begins at byte N, although N is
  documented in kB (seen in 4.2.2, 4.4.7 and 4.6.4; not checked in 4.6.10), see
  [tshark-behaviour.md](../tshark-behaviour.md#live-capture-51).
