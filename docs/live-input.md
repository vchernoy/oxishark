# Live and never-ending input: design note

Status: design only (issues #315 and #316). Nothing here is implemented except where it says "today".

## Use cases

- `tcpdump -U -w - -i eth0 | oxishark -r - ...`: a pipe that ends only when the capture is stopped.
- `ssh host 'tcpdump -U -w - ...' | oxishark -r - ...`: remote capture over SSH.
- A FIFO or socket fed by another tool, whose writer keeps it open.
- A long-running monitor started in the background (systemd, `nohup`, a container), where nobody watches a terminal: the output must go to a file or a collector, and statistics must not be mixed with frames.
- A metrics or log pipeline: statistics every N seconds as machine-readable lines.
- Interactive checks ("is anything arriving?") while a long run continues.

## Observations (today)

Input: a FIFO whose writer keeps it open after sending `corpus/synthetic/tcp_http.pcap`; tshark 4.2.2 and a debug build of `main`.

- Buffering. `-T fields -e frame.number`, stdout redirected to a file: without `-l` both tools print 0 lines while the writer keeps the FIFO open (the frames appear when the input ends); with `-l` both print all frames as they arrive. oxishark matches tshark; `-l` already works.
- Signals with `-q -z conv,tcp`: tshark exits 0 and prints the table on SIGINT, SIGTERM and SIGHUP; both tools are killed by SIGUSR1 without output. oxishark is killed by all four and loses the statistics (issue #315).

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
5. Flush policy (owner's design). Flush when either N output lines are buffered or the oldest unflushed line is T old, whichever comes first.
   - Count printed lines, not input packets, so a selective filter does not flush empty buffers.
   - The time trigger must fire on its own, even if no more packets arrive (a timer thread, or a read with a timeout): two matching packets followed by 30 minutes of silence still appear after T.
   - Flags: `-l` (tshark compatible, flush every line), `--flush-lines N`, `--flush-interval T`. When the input is not a regular file (pipe, FIFO, socket), the default is a time flush (for example 1 s or 200 ms); for a regular file the default stays block-buffered, as today.
   - Prior art for a size/time window: Kafka producers (`batch.size` with `linger.ms`: send when the batch is full or has waited long enough), GNU `stdbuf` and `grep --line-buffered` (only all-or-nothing line buffering), logging libraries that flush a buffered handler on a size or a timer. The size-or-time rule is the common one; tshark and tcpdump only offer per-line or per-packet flushing.
6. The final `-z` tables stay on stdout at the end, as today.

## Constraints

- `unsafe_code = forbid` in the workspace: handling signals needs a small dependency (for example `signal-hook`, MIT or Apache-2.0, which keeps the unsafe code inside the dependency) or a design without handlers (a watcher thread on a signal-iterator). `cargo deny` must accept the licenses. The wasm build is unaffected: this is CLI only.
- Windows has no SIGUSR1 or SIGINFO: the snapshot is a no-op there; `--stats-interval` works everywhere.
- Statistics are read at a frame boundary, so a snapshot never shows a half-updated table.

## Recommended first step

Step 1 (graceful signals, #315): a bug against observed tshark behaviour, small, and the prerequisite for everything else. Then step 2 (SIGUSR1 and SIGINFO snapshot to stderr) and step 3 (`--stats-interval`) share one snapshot function; `--stats-file` follows. Implementation waits for the owner's go-ahead.
