# oxishark-mcp: packet captures for AI agents without a shell

`oxishark-mcp` is a small program that lets an AI client (Claude Code, Claude Desktop and others that speak the
[Model Context Protocol](https://modelcontextprotocol.io)) ask questions about the packet captures in one folder. It only reads, only in that
folder, and every answer has a limited size.

An agent **with** a shell does not need it: [agents.md](agents.md) shows how to use `oxishark` and `oxiwatch` directly.

## Connect it

Since 0.3.0 the server is in the release archives, so the [installation](../README.md#install-the-cli) of `oxishark` with the install script or Homebrew also installs `oxishark-mcp`.
With Rust it can be built from crates.io, or from `main`:

```bash
cargo install --locked oxishark-mcp
```

```bash
cargo install --locked --git https://github.com/vchernoy/oxishark oxishark-mcp
```

The `--root` folder must exist before the server starts. It can be empty. Choose a folder whose captures, including those in subfolders, you want the client to read.

**Claude Code:**

```bash
mkdir -p ~/captures
claude mcp add captures -- oxishark-mcp --root ~/captures
```

In PowerShell on Windows, put the `--` in quotes and write `$HOME` instead of `~`:

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\captures" | Out-Null
claude mcp add captures '--' oxishark-mcp --root $HOME\captures
```

Without the quotes PowerShell takes the `--` away when `claude` is the script that npm installs, and the answer is `error: unknown option '--root'`.
Windows PowerShell 5.1 passes `~` on as it is, and the server then finds no such folder. In `cmd` it is
`claude mcp add captures -- oxishark-mcp --root "%USERPROFILE%\captures"`. `claude mcp list` tells whether the server connects.

If Claude Code reports `CONNECTION_CLOSED`, run `oxishark-mcp --root ~/captures call` in a terminal with the same folder path (use `$HOME\captures` in PowerShell). This checks the root and lists the tools. If the folder is missing, the terminal shows the path error. Create the folder and reconnect.

**Claude Desktop** (`claude_desktop_config.json`) and other clients with a configuration of this form; paths have to be written out in full:

```json
{
  "mcpServers": {
    "captures": {
      "command": "/home/me/.cargo/bin/oxishark-mcp",
      "args": ["--root", "/home/me/captures"]
    }
  }
}
```

On Windows each `\` in a path is written twice: `"command": "C:\\Users\\me\\.cargo\\bin\\oxishark-mcp.exe"` and
`"args": ["--root", "C:\\Users\\me\\captures"]`.

Then ask, for example: "What happened in scan.pcap? Which ports are open, and which packets show it?"

| Option | |
|---|---|
| `--root <folder>` | an existing folder with the captures (required); the folders below it count too |
| `--timeout <seconds>` | the time for reading a capture in one call, 60 unless given; the answer then has what was read until there |
| `--max-mib <MiB>` | the same as a size, after decompression, 65536 unless given |
| `call <tool> <json>` | answers one call and exits: `oxishark-mcp --root web/examples call summary '{"capture": "portscan.pcap"}'` |

[More options](#how-captures-are-read) say how the packets are decoded, for example when NTP runs on another port.

**Tested with** Claude Code 2.1.358 (connecting), and with calls of all tools from the official clients for Python (`mcp` 2.4.1) and TypeScript
(`@modelcontextprotocol/client` 2.6.0), in the protocol versions 2026-07-28 and 2025-11-25, on Linux.
Connecting from Claude Code was also checked on Windows. Claude Desktop has not been tried.

## Tools

| Tool | Answers |
|---|---|
| `list_captures` | which captures there are: pcap, pcapng and snoop, also compressed with gzip, zstd or LZ4 |
| `summary` | packets, times, protocols, rows in each log, the 10 connections with the most bytes, TCP problems, and alerts of the [built-in rules](oxiwatch.md#built-in-rules-the-web-pages-alerts-tab) and your own |
| `log` | rows of `conn`, `dns`, `http`, `ssl`, `x509`, `files`, `ssh`, `ftp`, `dhcp` and `ntp`, with the columns of [Zeek](https://docs.zeek.org/en/current/logs/index.html) |
| `packets` | one row per packet that a display filter selects, with the fields asked for; a date in the filter is in UTC unless it names a zone |
| `packet` | all fields of one packet |

`log` can select, sort and count, so that a model does not have to read and add up rows itself:

- `where` is the condition of the [rule language](oxiwatch.md#rule-file-format), for example `conn_state in {S0, REJ} and id.resp_p < 1024`,
  without named lists.
- `sort` takes a column, with `-` in front for the largest first.
- `group_by`, `sum` and `distinct` give one row for each group: `"group_by": ["id.orig_h"], "distinct": ["id.resp_p"]` tells how many ports each host tried.
- `packet_filter`, a column of `conn` and on request of every log with a `uid`, is the filter that gives the packets of the row.

The values are those of `oxiwatch --json` and `oxishark -T fields`, compared on the captures of this repository in CI. A frame has the fields of the
default profile (tshark 4.6), with TCP reassembly and IP defragmentation on. The next section tells how to change that.

## How captures are read

These options are set once, by the person who connects the server. They hold for every call, and the model cannot change them.

| Option | |
|---|---|
| `-d udp.port==<port>,<protocol>` | decodes a UDP port as `dns`, `mdns`, `llmnr`, `dhcp`, `ntp`, `ssdp` or `vxlan` (the inner Ethernet header), or not at all (`data`). A range of ports is `5000-5010` |
| `-o <name>:<TRUE\|FALSE>` | sets a preference, all of which are on: `ip.defragment`, `ipv6.defragment`, `tcp.desegment_tcp_streams`, `tcp.analyze_sequence_numbers`, `tcp.relative_sequence_numbers` |
| `--compat <release>` | gives the fields as tshark `4.0`, `4.2`, `4.4` or `4.6` does, also with a patch version (`4.6.4`). 4.6 is the default |
| `--rules <file>` | adds the [alert rules](oxiwatch.md#rule-file-format) of a file to the built-in ones |

```bash
claude mcp add captures -- oxishark-mcp --root ~/captures -d udp.port==1123,ntp --rules ~/my.rules
```

- `-d` and `-o` are the options of tshark and `oxishark`, with the same values and the same messages, and can be copied from a command line. Each can be given more than once;
  for the same port or name the last one wins. As in tshark, any value other than `TRUE` switches a preference off. The server has none of tshark's other options.
- **They and `--compat` change** `packets`, `packet`, and the protocols and TCP problems in `summary`. **They do not change** the logs, the connections and the alerts, which follow
  Zeek and not tshark: `-d udp.port==1123,ntp` gives NTP fields, but no row in the log `ntp`.
- An option can leave a part of `summary` empty: with `-o tcp.analyze_sequence_numbers:FALSE` there are no TCP problems. So `summary` lists the options of this kind in `options`,
  if there are any.
- `--rules` can be given more than once and changes only the alerts in `summary`. The files are read once, at the start; a mistake in one of them ends the server with a message.
  A rule with the name of a built-in one takes its place, for example to set another threshold.
- **An alert of a built-in rule is a place to look at, not a finding.** The [built-in rules](oxiwatch.md#built-in-rules-the-web-pages-alerts-tab) are made for short captures: more than
  5 ports, 5 failed connections or 2 unknown names in a minute are enough, and ordinary traffic does that. When one of them has fired, `alerts` has the text `low_thresholds`, which
  tells the client so. For a busy network give rules with higher thresholds, such as those of
  [`examples.rules`](../crates/oxiwatch/rules/examples.rules).
- The server does not read the variable `OXISHARK_COMPAT` of `oxishark`. A variable is inherited without being seen, and the same client would get other answers when it is started from
  another place.

## Answers

```json
{"schema_version": "0", "complete": true, "truncated": true, "next_cursor": "3-90d0f4dfc891b599",
 "matched": 47, "columns": ["uid", "id.resp_p", "conn_state"],
 "rows": [["Cn4NiQTIqNlsrD39yT", 8080, "SF"], ["C7a6TWUOfYhtCrZdKg", 8080, "SF"], ["C3oaUJfEMzGxp1Khlr", 8080, "SF"]]}
```

- `rows` has the cells in the order of `columns`; an unset cell is `null`, a field with several values a list. Columns that are unset in every row are left out unless they were asked
  for, and `log` names them in `unset_columns`.
- **Size:** 50 rows and 16 KiB unless `limit` (up to 200) and `max_bytes` (4,096 to 65,536) say otherwise. The protocol sends an answer twice, as text and as structured content, so a message has about double that size. `summary` has a fixed form of 24 KiB at most.
- **More rows:** `truncated` is true, and `next_cursor` goes into the next call as `cursor`, with the same arguments. A cursor ends when the file changes. `log` gives none
  when the reading stopped on time or memory, because the next call would have other rows.
- **Long cells** are cut after 256 bytes (1024 in `packet`; less when a row would not fit) and listed in `cut_cells` as `[row, column, whole length]`.
- **`complete` is false** when a limit or a damaged file ended the reading early, and `problem` says why. `packets` stops where its page is full, so it tells damage behind that place on a
  later page, or with `count`.
- `schema_version` is `"0"`: the form may still change. From `"1"` on, properties will only be added.

Nothing is kept between calls: each one reads the file again. On a shared machine with 4 cores, for a generated capture of 55 MB with 128,799 packets:

| Call | Time | Memory |
|---|---:|---:|
| `summary` | 0.75 s | 20 MB |
| `log` (`conn`) | 0.28 s | 16 MB |
| `packets` with a filter, counting all | 0.37 s | 12 MB |
| `packets`, first page | under 0.01 s | 12 MB |

One capture is read at a time; other calls wait, and a client can cancel them. A reading stops at 1.5 million connections, and on Linux also when it has taken 1 GiB of memory
(the largest seen in tests with a hostile file was 1.5 GB); the answer is then about the part before.

## What to know before you connect it

- **The answers go to your client, and from there usually to a language model in the cloud.** They hold what is in the packets: addresses, host names, URLs, user names, parts of
  headers. Use a folder with captures that may leave your machine. Hiding such values is planned ([#782](https://github.com/vchernoy/oxishark/issues/782)).
- **Text in packets can be written to mislead a model** ("ignore your instructions ..."). The server puts such text only into cells, names their columns in `text_from_packets`, and writes out control
  characters and invisible ones (`\u{1b}`, `\u{202e}`). A plain sentence still reaches the model. So do not give the same agent tools that can do harm without your consent.
- **Only the folder:** paths have no `..`, are checked again after links are followed, and only regular files are opened. For anything else the message is the same, whether the file exists or
  not. Somebody who can change the folder while a call runs can still get past the check.
- **`--rules` names files outside the folder.** Only the person who starts the server can do that. The client sees the name and the texts (`msg`, `sub`) of a rule in its alerts, never the path.
- **No writing, no network, no live capture, no contents of streams.** There is no tool for them. Single fields can hold a few bytes of contents, cut as above.
- **Damaged and hostile files** end with a message or an incomplete answer, also compressed ones that would grow without end. The limit on memory is exact only on Linux:
  elsewhere a file with millions of messages in few connections can still take a lot of it.

## For developers

The crate is `crates/oxishark-mcp`: `tools/` answers, `answer.rs` keeps the size, `files.rs` the folder, `settings.rs` how captures are read, `pass.rs` the time, `rpc.rs` speaks the protocol (written from the
specification, without an SDK; `serde_json` is its only dependency from outside). It answers clients since version 2026-07-28, which name the version in each request, and those from
2024-11-05 on, which begin with `initialize`. The design is in [#782](https://github.com/vchernoy/oxishark/issues/782), and which options of
`oxishark` the server takes, and why not the others, in [#1310](https://github.com/vchernoy/oxishark/issues/1310).

`python3 tools/agents/check.py` puts [15 questions with known answers](https://github.com/vchernoy/oxishark/blob/main/tools/agents/questions.json) to the server, and
`tools/agents/packets.py` compares its cells with the command line, also under these options.
