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

## Defects that were found and are already fixed on master (no report needed)

The same comparison hit these in 4.6.10; the master sources (read, not run) have the fix, so
they will go away with a later 4.6.x or 4.8 release. oxishark copies the released behaviour.

- DNS `TXT` record: `while (rr_len != 0)` with a signed counter keeps reading past the record
  when the strings add up to more than RDLENGTH, so everything after the record is lost
  (master: `rr_len > 0`).
- DNS bitstring labels (`\[x...]`) are not counted in `name_len`, so the name shown is cut
  to the length of the plain labels (or empty, which then throws); master counts them.
- DNS compression-pointer loop check `indir_offset == offset + 2` (a pointer to the byte after
  the pointer's own end is called a loop); master has `offset - 2`.
- A TCP SACK option shorter than 10 bytes: the D-SACK code reads eight bytes that are not there
  and throws, which hides everything above TCP; master only does that when blocks were parsed.
