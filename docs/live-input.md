# Live and never-ending input: design note

Status: implemented (issues #315 and #316), except `--stats-file -` (refused: "not supported yet") and `--messages-file`: stopping on SIGINT, SIGTERM and SIGHUP (point 1 of the proposal); the flush policy (point 5 of the proposal: `-l`, `--flush-lines`, `--flush-interval`); the statistics snapshots (points 2 to 4: SIGUSR1/SIGINFO, `--stats-interval`, `--stats-file`), in `oxishark-input` (`snapshot.rs`) on top of the signal handling of #558; and live capture from an interface (issue #51, [below](#live-capture-from-an-interface)).

## Use cases

- `tcpdump -U -w - -i eth0 | oxishark -r - ...`: a pipe that ends only when the capture is stopped.
- `ssh host 'tcpdump -U -w - ...' | oxishark -r - ...`: remote capture over SSH.
- A FIFO or socket fed by another tool, whose writer keeps it open.
- A long-running monitor started in the background (systemd, `nohup`, a container), where nobody watches a terminal: the output must go to a file or a collector, and statistics must not be mixed with frames.
- A metrics or log pipeline: statistics every N seconds as machine-readable lines.
- Interactive checks ("is anything arriving?") while a long run continues.

## Observations (before the implementation)

Input: a FIFO whose writer keeps it open after sending `corpus/synthetic/tcp_http.pcap`; tshark 4.2.2 and a debug build of `main`.

- Buffering. `-T fields -e frame.number`, stdout redirected to a file: without `-l` both tools print 0 lines while the writer keeps the FIFO open (the frames appear when the input ends); with `-l` both print all frames as they arrive. oxishark matches tshark; `-l` already works.
- Signals with `-q -z conv,tcp`: tshark exits 0 and prints the table on SIGINT, SIGTERM and SIGHUP; both tools are killed by SIGUSR1 without output. oxishark was killed by all four and lost the statistics (issue #315). It now ends as tshark does on the first three, and SIGUSR1 prints a snapshot while the run goes on.

## Prior art (from the manuals; verify before copying behaviour)

- tshark: `-l` flushes after each packet; `-a duration:N` and `-b` (ring buffer) bound a live capture; `-z` statistics print at the end; SIGINFO prints only a packet count on BSD and macOS.
- tcpdump: `-l` (line-buffered) and `-U` (packet-buffered output); statistics on SIGINFO (BSD, macOS) or SIGUSR1 (Linux), per its man page.
- dd: statistics on SIGUSR1 (GNU) or SIGINFO (BSD, macOS); `status=progress` prints periodically on stderr.
- pv: progress on stderr, interval `-i`, a numeric mode `-n` for scripts.
- rsync: `--info=progress2` for an overall progress line.
- iftop, nload: interactive terminal displays; not a model for batch use.
- Zeek and Suricata: logs written continuously to files (Zeek TSV or JSON logs, Suricata `eve.json` with periodic `stats` events), consumed by other tools.

The common pattern: data on stdout, human or periodic status on stderr, an on-demand signal for a snapshot, and a file of JSON lines for tools.

## Proposal

1. Signals (issue #315, a bug). SIGINT, SIGTERM and SIGHUP stop reading, flush the output, print the `-z` statistics and exit 0, as tshark does.
2. Snapshot on demand. SIGUSR1 (Linux) and SIGINFO (macOS and BSD, Ctrl+T) print one line to stderr without stopping, like `dd`: frames read, bytes, frames shown, elapsed time, current rate. It is an extension: tshark is killed by SIGUSR1 and SIGINFO prints only a count.
3. Periodic snapshots: `--stats-interval SECONDS` prints the same line on a timer.
4. Where output goes (owner's point: do not mix kinds of output).

   | Kind | Destination |
   |---|---|
   | Frames, `-z` tables printed at the end | stdout |
   | Errors and warnings (cut-short capture, unreadable file) | stderr |
   | Statistics: final, on SIGUSR1/SIGINFO, periodic | a separate destination: `--stats-file PATH` (JSON lines, one object per snapshot); default stderr, like `dd` |

   With `--stats-file` a background run has no terminal dependency and a collector can tail the file; stdout stays a clean stream of frames. Open question: whether errors and statistics should also be separable from each other when both go to stderr (a human reading a terminal is fine; a log pipeline is not). Option: statistics always carry a fixed prefix on stderr and `--stats-file -` sends them to stdout as JSON lines; a `--messages-file` for errors could follow if someone needs it. Periodic outputs oxishark has today: none (everything is per frame or printed once at the end); the snapshots proposed here would be the first.
   Implemented: the line is `oxishark: statistics: N frames read (B bytes), S shown, T s, R frames/s` (rate since the previous snapshot). Signals are received by a watcher thread (`signal-hook` iterator, no handler code of ours); with `--stats-file` snapshots and a final record go to the JSON file only (keys `time`, `reason`, `elapsed`, `frames_read`, `bytes_read`, `frames_shown`, `rate`), without it to stderr; the final record is written only when a file is set, so a plain run prints nothing extra, as tshark. Counters are atomics updated per frame, so a snapshot may be a frame apart between two counters. `--stats-file -` for stdout and a `--messages-file` remain open. Tests: `sigusr1_prints_a_snapshot_and_the_run_continues`, `stats_file_gets_a_final_json_line`, `stats_interval_writes_snapshots_while_the_input_stays_open`.
5. Flush policy (owner's design). Flush when either N output lines are buffered or the oldest unflushed line is T old, whichever comes first.
   - Count printed lines, not input packets, so a selective filter does not flush empty buffers.
   - The time trigger must fire on its own, even if no more packets arrive (a timer thread, or a read with a timeout): two matching packets followed by 30 minutes of silence still appear after T.
   - Flags: `-l` (tshark compatible, flush every line), `--flush-lines N`, `--flush-interval T`. When the input is not a regular file (pipe, FIFO, socket), the default is a time flush (for example 1 s or 200 ms); for a regular file the default stays block-buffered, as today.
   - Implemented. `-l` flushes after every printed packet, as `tshark -l` (checked with tshark 4.2.2 on a FIFO whose writer stays open: no output without `-l`, every frame as it arrives with it). `--flush-lines N` and `--flush-interval T` (seconds, or `ms`) are the window; the first trigger wins. Lines are counted in the output bytes (newlines), so a filter that hides most packets does not flush empty buffers. A timer thread (`crates/oxishark-cli/src/flush.rs`) flushes the shared buffer when the oldest unflushed byte is T old, so a lone packet followed by silence still appears within T. With none of the three options, input that is not a regular file (pipe, FIFO, socket, checked with `fstat` on stdin or `metadata` on the path) gets a 200 ms time window; a regular file stays block-buffered. With only `--flush-lines` there is no time trigger, as asked. Tests: `a_lone_packet_is_flushed_after_the_interval`, `flush_lines_writes_out_a_full_window_while_the_input_stays_open` and `line_buffered_output_arrives_before_stdin_closes` in `crates/oxishark-cli/tests/cli_live.rs` (a child with an open stdin pipe, generous 10 s bounds).
- Prior art for a size/time window: Kafka producers (`batch.size` with `linger.ms`: send when the batch is full or has waited long enough), GNU `stdbuf` and `grep --line-buffered` (only all-or-nothing line buffering), logging libraries that flush a buffered handler on a size or a timer. The size-or-time rule is the common one; tshark and tcpdump only offer per-line or per-packet flushing.
   - Comparison of the knobs (from the manuals): `tshark -l` (flush after each packet); `tcpdump -l` (line-buffer stdout), `-U`/`--packet-buffered` (write each packet to the output file as it arrives) and `--immediate-mode` (do not hold packets in the kernel capture buffer; a different layer from output flushing); `curl -N`/`--no-buffer` (disable buffering of the output stream; all or nothing); `grep --line-buffered` and `stdbuf -oL`/`-o0` (all or nothing, and `stdbuf` only affects programs that use C stdio); `journalctl -f` follows the journal and prints entries as they appear (no batching knob); Kafka `batch.size` + `linger.ms` (size or time, the model used here). oxishark's default for a pipe is the time-only window of 200 ms: a small `linger`, no extra latency worth noticing, and far fewer write calls than flushing every packet.
6. The final `-z` tables stay on stdout at the end, as today.

## Constraints

- `unsafe_code = forbid` in the workspace: handling signals needs a small dependency (for example `signal-hook`, MIT or Apache-2.0, which keeps the unsafe code inside the dependency) or a design without handlers (a watcher thread on a signal-iterator). `cargo deny` must accept the licenses. The wasm build is unaffected: this is CLI only.
- Windows has no SIGUSR1 or SIGINFO: the snapshot is a no-op there; `--stats-interval` works everywhere.
- Statistics are read at a frame boundary, so a snapshot never shows a half-updated table.

## Recommended first step

Step 1 (graceful signals, #315): a bug against observed tshark behaviour, small, and the prerequisite for everything else. Then step 2 (SIGUSR1 and SIGINFO snapshot to stderr) and step 3 (`--stats-interval`) share one snapshot function; `--stats-file` follows. All of these are done.

## Live capture from an interface

Implemented (issue #51): `crates/oxishark-input/src/live.rs`, used by `oxishark -i`. For the options see the
[CLI reference](cli-reference.md#live-capture), for the comparison [tshark-behaviour.md](tshark-behaviour.md#live-capture-51).

- **An external program.** `open_live` starts `dumpcap -q -i <interface> ... -w -`, or `tcpdump -U -i <interface> ... -w -`
  if there is no `dumpcap`, and reads its standard output like any other pipe. This process needs no rights, there is no
  new dependency and no `unsafe` code.
- **Finding it.** `dumpcap` in every directory of `PATH`, then in `/usr/sbin`, `/usr/local/sbin`, `/sbin`, the Wireshark
  application on macOS or its directory on Windows, then the same for `tcpdump`. Relative and empty entries of `PATH` are
  skipped, because they mean the current directory.
- **Arguments.** No shell. Each value is one argument after its option, where both programs take it as the value
  whatever it looks like. `tcpdump` gets the filter after `--`, so it cannot become an option such as `-z`, which runs a command.
- **Stopping.** SIGINT, SIGTERM or SIGHUP, enough packets, or a closed output (seen by `poll`, not only at the next write:
  see below) send SIGTERM to the program. What it still writes is read to the end. A program that stays silent for 3 s, or is not done
  after 10 s, is killed; a second signal later than half a second after the first ends at once. SIGTERM is repeated every 0.5 s,
  because dumpcap can miss one while it starts. A program that a signal ends before it can handle it, as Ctrl+C does
  early on, was interrupted and has not failed. A SIGHUP that was ignored at the start (`nohup`) stays ignored; on Linux that is read from
  `/proc/self/status`, elsewhere a shell is asked, and that way was only tested on Linux. Every other way out drops the
  reader, which kills the program and waits for it. Only SIGKILL cannot be handled: the program then ends when it
  writes its next packet or, for `-b`, its next progress line.
- **Stopping on Windows.** The console sends Ctrl+C to the capture program as well, which then writes out what it holds and
  ends. oxishark only sets a flag (`signal-hook`, on the signals of the C runtime library), and a thread looks at it every 50 ms:
  a blocked read of a pipe cannot wait for a key without `unsafe` code. The program is killed when it stays silent for 3 s after the
  key, is not done after 10 s, or still runs 1 s after the end of its output (dumpcap does while a named pipe that it reads
  stays open), and what it had written is still read. A second key, at least half a second later, kills it at once and gives up the rest.
  The next key half a second after that ends oxishark itself, so that a stalled reader cannot hold it. Ctrl+Break is not caught: the
  C runtime library reports a user who logs off in the same way, and that must not stop a capture that runs as a service.
  `tools/windows/ctrl_c.py` tests this in CI with a stand-in for `dumpcap`.
- **A closed output.** `poll` on the standard output, if that is a pipe or a socket, reports a reader that has gone. Linux does so
  whatever event is asked for; macOS, OpenBSD and illumos only if one is. oxishark asks for `POLLRDBAND`, which never comes on a pipe, as
  `tail -f` of the GNU coreutils does (its `iopoll.c` names these systems, and macOS 11 as the first one where it works). Tested on
  Linux only. Where it does not work, the capture ends at the next row instead.
- **A stalled reader.** The standard output of a live capture waits with `poll` for the reader and for signals. One signal leaves a
  pager its time; a second one during the same wait, at least half a second later, gives the rest of the output up (exit code 2). So
  rows and `-w -` need two signals: the capture still runs, and the first one arrives during the wait. What is written
  after the capture (`-q -z` tables, `--ox-log-dir -`, the names of `-b printname:stdout`) can need three, because the
  first one ends the capture. `oxishark -r -` does not have that yet.
- **Logs.** `--ox-log` and `--ox-rules` keep the capture going when nobody reads the rows any more. The files are written once, at
  the end, and not at all if the capture failed or was interrupted before it began, so those of an earlier run stay. They are also
  written when the run ends early because its output cannot be written: the packets do not come again. If the program fails, its
  exit code counts even when nobody reads the rows. `-b` leaves the packets to dumpcap
  and is refused together with the logs, `--log-file`, `--stats-file` and `--stats-interval`.
- **Messages.** A thread reads the standard error of the program: progress is dropped, the counts of lost packets are kept for the end,
  everything else is passed on with `oxishark:` in place of the program's name, 64 KiB of a line at most. The thread ends with the
  program, also when a child of the program keeps the standard error open.
- **Speed.** The programs write every few packets on their own. Waking up for each write made dumpcap lose packets,
  so the pipe holds 1 MiB (Linux) and small reads are at least 1 ms apart. `-w` without other output does not dissect the
  packets.
- **Files.** `-w` writes the saved packets out whenever nothing more is waiting in the pipe, and whole blocks at a time.
  `-b` gives the file name to `dumpcap` (`capture_files`). With `-F pcap` dumpcap gets `-P`, and the file is of the kind that it
  delivers.
- **`oxiwatch -i`** (`crates/oxiwatch/src/live.rs`) uses the same `open_live`. Before it waits for the next frame it writes out
  finished rows and waits with a limit (`Reader::wait_for_more`), so that connections also end while nothing arrives. See
  [oxiwatch.md](oxiwatch.md#live-capture--i).

Lost packets on `lo`, 400-byte datagrams, a 4-core virtual machine that was also compiling (one run each,
2026-12-23; the same traffic was not shared between the runs):

| Packets per second | `oxishark -i` to a file | `dumpcap -w - \| oxishark -r - -w` | `tshark -w` | `oxishark -i -T fields` | `dumpcap -w - \| oxishark -r - -T fields` | `tshark -T fields` |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20,000 | 0 | 0 | 0 | 0 | 0 | 0 |
| 100,000 | 0 | 0 | 0 | 0 | 0 | 0 |
| 200,000 | 0.1% | 28.9% | 0 | 0.3% | 1.1% | 1.6% |

As fast as the sender could go (about 400,000 to 600,000 per second) `oxishark -i` to a file kept 67% to 89% and `tshark -w` 90%
to 94%: tshark's dumpcap writes the file itself. For such rates use `-b` or `dumpcap`.

Not done: the default interface without `-i`, extcap interfaces, `--time-stamp-type`, a stop by oxishark itself (a closed
output) that keeps the last packets on Windows. On macOS CI runs the tests with stand-ins for both programs. On Windows no real interface was tried.
The test `loopback_with_the_installed_programs` captures with a real `tcpdump` where one is installed, and CI installs one: there
`OXISHARK_REQUIRE_CAPTURE` makes a missing program a failure.
