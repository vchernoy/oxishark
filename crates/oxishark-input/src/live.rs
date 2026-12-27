//! Live capture: starts an installed `dumpcap`, or `tcpdump` if there is no `dumpcap`, and reads
//! the packets from its standard output.
//!
//! This process never opens a network interface: only the helper program needs the rights for it.
//! The program is started directly, without a shell, and every value from the command line is a
//! separate argument where the program expects a value, so an interface name or a capture filter
//! can become neither an option nor a command.
use crate::{OpenFailure, Reader};
use oxishark_core::{CaptureReader, OpenError};
use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::ChildStderr;
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long a stopped program may stay silent before it is killed.
const STOP_IDLE: Duration = Duration::from_secs(3);
/// How long a stopped program may take in total.
const STOP_TOTAL: Duration = Duration::from_secs(10);
/// A second signal this long after the first one stops at once. Sooner, both have one cause:
/// `timeout` signals the process and then its group.
pub(super) const STOP_AGAIN: Duration = Duration::from_millis(500);
/// How long a program that Ctrl+C has stopped may still run after the end of its output.
#[cfg(windows)]
const STAY: Duration = Duration::from_secs(1);
/// How often a program that still runs is asked to stop. dumpcap forgets a SIGTERM that arrives
/// while it starts (observed), and would capture for ever.
#[cfg(unix)]
const STOP_REPEAT: Duration = Duration::from_millis(500);
/// How often to look whether the reader of the output has gone, where a wait may miss it.
#[cfg(unix)]
const LOOK_AGAIN: Duration = Duration::from_secs(1);
/// How long our own copy of a signal may come after the end of the program that got it too, as
/// both do from Ctrl+C.
#[cfg(unix)]
const SAME_SIGNAL: Duration = Duration::from_millis(200);

/// The most that is kept of a line of messages.
const LINE_SIZE: usize = 64 * 1024;

/// The most that is read at once.
const READ_SIZE: usize = 256 * 1024;

/// Programs write every packet or two on their own. Reads that found less than `SMALL` bytes are at
/// least `GATHER` apart: waking up for each packet of a fast capture takes processor time from the
/// program that captures, which then loses packets.
#[cfg(unix)]
const GATHER: Duration = Duration::from_millis(1);
#[cfg(unix)]
const SMALL: usize = 32 * 1024;

/// The size of the pipe on Linux: the largest that needs no privileges.
#[cfg(target_os = "linux")]
const PIPE_SIZE: usize = 1024 * 1024;

/// One interface to capture on (`-i`) with its options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // one bool per command-line switch
pub struct Interface {
    /// A name, a number of the list ([`list_interfaces`]), or `-` for the standard input.
    pub name: String,
    /// `-f`: the capture filter.
    pub filter: Option<String>,
    /// `-s`: the snapshot length, 0 for the largest.
    pub snaplen: Option<u32>,
    /// `-y`: the link-layer type.
    pub link_type: Option<String>,
    /// `-B`: the size of the kernel buffer in MiB.
    pub buffer: Option<u32>,
    /// `-p`: do not use promiscuous mode.
    pub no_promiscuous: bool,
    /// `-I`: monitor mode.
    pub monitor: bool,
}

/// Files that `dumpcap` writes itself (`-w` with `-b`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingFiles {
    /// The name that the file names are made from.
    pub path: String,
    /// The conditions for the next file, `filesize:1000` and so on.
    pub conditions: Vec<String>,
    /// Let the group read the files (`-g`).
    pub group: bool,
    /// Comments for each file (`--capture-comment`).
    pub comments: Vec<String>,
}

/// What to capture and when to stop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaptureOptions {
    /// The interfaces. For [`list_link_types`] none means the default interface.
    pub interfaces: Vec<Interface>,
    /// Stop after this many packets.
    pub count: Option<u32>,
    /// Other conditions to stop on (`-a`), `duration:10` and so on.
    pub stop: Vec<String>,
    /// pcap instead of pcapng, with the time stamps as `dumpcap` writes them: microseconds in 4.2,
    /// nanoseconds from 4.4 on. It stays with pcapng where pcap will not do, as for several
    /// interfaces. `tcpdump` always writes pcap.
    pub pcap: bool,
    /// Files written by `dumpcap`, for [`capture_files`].
    pub ring: Option<RingFiles>,
    /// End the capture when the reader of our standard output has gone away.
    pub follow_output: bool,
    /// No message about the start of the capture.
    pub silent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Dumpcap,
    Tcpdump,
}

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Self::Dumpcap => "dumpcap",
            Self::Tcpdump => "tcpdump",
        }
    }
}

/// An installed capture program.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Program {
    kind: Kind,
    path: PathBuf,
}

/// Directories that hold the programs but are often not on PATH.
fn usual_places() -> Vec<PathBuf> {
    if cfg!(windows) {
        ["ProgramFiles", "ProgramFiles(x86)"]
            .iter()
            .filter_map(std::env::var_os)
            .map(|dir| Path::new(&dir).join("Wireshark"))
            .collect()
    } else {
        let mut dirs = vec!["/usr/sbin", "/usr/local/sbin", "/sbin"];
        if cfg!(target_os = "macos") {
            dirs.push("/Applications/Wireshark.app/Contents/MacOS");
        }
        dirs.into_iter().map(PathBuf::from).collect()
    }
}

fn is_program(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| {
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = true;
        m.is_file() && executable
    })
}

/// Looks for `dumpcap` in every directory of `path`, then in the `usual` ones, then the same for
/// `tcpdump`. An empty or relative entry of `path` means the current directory or one below it,
/// which other people may write to, so no program is run from there.
fn search(path: Option<&OsStr>, usual: &[PathBuf]) -> Option<Program> {
    let dirs: Vec<PathBuf> = path
        .map(|path| std::env::split_paths(path).collect())
        .unwrap_or_default();
    [Kind::Dumpcap, Kind::Tcpdump].into_iter().find_map(|kind| {
        let file = format!("{}{}", kind.name(), std::env::consts::EXE_SUFFIX);
        dirs.iter()
            .chain(usual)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(&file))
            .find(|path| is_program(path))
            .map(|path| Program { kind, path })
    })
}

fn find() -> Result<Program, String> {
    search(std::env::var_os("PATH").as_deref(), &usual_places()).ok_or_else(|| {
        "live capture needs dumpcap or tcpdump, and neither was found on PATH. Install one of them:\n  \
         Debian, Ubuntu: sudo apt install tcpdump (or wireshark-common for dumpcap)\n  \
         Fedora: sudo dnf install tcpdump (or wireshark-cli for dumpcap)\n  \
         Windows: Wireshark with Npcap\n\
         To read a capture file use -r."
            .to_owned()
    })
}

/// The arguments for one interface. `dumpcap` and `tcpdump` share these options and take the next
/// argument as the value of `-i`, `-s` and `-y`, also when it starts with a dash.
fn interface_args(kind: Kind, interface: &Interface, args: &mut Vec<OsString>) {
    let mut value = |option: &str, value: String| {
        args.push(option.into());
        args.push(value.into());
    };
    value("-i", interface.name.clone());
    if let Some(n) = interface.snaplen {
        value("-s", n.to_string());
    }
    if let Some(name) = &interface.link_type {
        value("-y", name.clone());
    }
    if let Some(mib) = interface.buffer {
        // tcpdump counts in KiB.
        let size = match kind {
            Kind::Dumpcap => u64::from(mib),
            Kind::Tcpdump => u64::from(mib) * 1024,
        };
        value("-B", size.to_string());
    }
    if let (Kind::Dumpcap, Some(filter)) = (kind, &interface.filter) {
        value("-f", filter.clone());
    }
    if interface.no_promiscuous {
        args.push("-p".into());
    }
    if interface.monitor {
        args.push("-I".into());
    }
}

/// The whole command line for a capture.
fn capture_args(kind: Kind, options: &CaptureOptions) -> Result<Vec<OsString>, String> {
    let mut args: Vec<OsString> = Vec::new();
    match kind {
        Kind::Dumpcap => {
            // Progress lines end a dumpcap that outlives a killed oxishark at its next packet, as
            // nobody reads them any more. When it writes packets to the pipe, those do the same.
            if options.ring.is_none() {
                args.push("-q".into());
            }
            for interface in &options.interfaces {
                interface_args(kind, interface, &mut args);
            }
            for condition in &options.stop {
                args.extend(["-a".into(), condition.into()]);
            }
            args.push("-w".into());
            if let Some(ring) = &options.ring {
                args.push((&ring.path).into());
                for condition in &ring.conditions {
                    args.extend(["-b".into(), condition.into()]);
                }
                if options.pcap {
                    args.push("-P".into());
                }
                if ring.group {
                    args.push("-g".into());
                }
                for comment in &ring.comments {
                    args.extend(["--capture-comment".into(), comment.into()]);
                }
            } else {
                args.push("-".into());
                if options.pcap {
                    args.push("-P".into());
                }
            }
        }
        Kind::Tcpdump => {
            let needs = |what: &str| {
                Err(format!(
                    "{what} needs dumpcap (part of Wireshark), and only tcpdump was found"
                ))
            };
            if options.ring.is_some() {
                return needs("-b");
            }
            if !options.stop.is_empty() {
                return needs("-a duration and -a filesize");
            }
            let [interface] = options.interfaces.as_slice() else {
                return needs("capturing on several interfaces");
            };
            if interface.name == "-" {
                return needs("-i -").map_err(|e: String| format!("{e}. Use -r - instead"));
            }
            args.push("-U".into());
            interface_args(kind, interface, &mut args);
            args.extend(["-w".into(), "-".into()]);
        }
    }
    if let Some(n) = options.count {
        args.extend(["-c".into(), n.to_string().into()]);
    }
    // The filter is not the value of an option here: `--` keeps a leading dash from making it one.
    if let (Kind::Tcpdump, Some(filter)) = (
        kind,
        options.interfaces.first().and_then(|i| i.filter.as_ref()),
    ) {
        args.extend(["--".into(), filter.into()]);
    }
    Ok(args)
}

/// A line that a capture program wrote to its standard error.
#[derive(Debug, PartialEq, Eq)]
enum Line<'a> {
    /// The capture runs, on these interfaces (quoted).
    Started(String),
    /// The number of packets captured.
    Captured(u64),
    /// Packets that the system or the program dropped, and the interface if it is named.
    Dropped(u64, Option<&'a str>),
    /// Nothing to report.
    Note,
    /// Anything else: an error or a warning. The name of the program is taken off its first line,
    /// and the flag tells that it was there.
    Text(bool, &'a str),
}

fn classify(kind: Kind, line: &str) -> Line<'_> {
    let count = |text: &str| text.trim().parse::<u64>().ok();
    match kind {
        Kind::Dumpcap => {
            if let Some(names) = line.strip_prefix("Capturing on ") {
                return Line::Started(names.to_owned());
            }
            if let Some(n) = line.strip_prefix("Packets captured: ").and_then(count) {
                return Line::Captured(n);
            }
            // Packets received/dropped on interface 'Loopback: lo': 13/0 (pcap:0/...) (100.0%)
            if let Some((name, numbers)) = line
                .strip_prefix("Packets received/dropped on interface '")
                .and_then(|rest| rest.rsplit_once("': "))
            {
                let dropped = numbers
                    .split_once('/')
                    .and_then(|(_, rest)| rest.split(' ').next())
                    .and_then(count);
                let name = name.rsplit_once(": ").map_or(name, |(_, name)| name);
                return Line::Dropped(dropped.unwrap_or(0), Some(name));
            }
            if line.starts_with("File: ") || line.starts_with("Packets: ") {
                return Line::Note;
            }
            match line.strip_prefix("dumpcap: ") {
                // Its new name is unknown to older releases.
                Some(text) if text.starts_with("'-P' is deprecated") => Line::Note,
                Some(text) => Line::Text(true, text),
                None => Line::Text(false, line),
            }
        }
        Kind::Tcpdump => {
            let (named, text) = line
                .strip_prefix("tcpdump: ")
                .map_or((false, line), |text| (true, text));
            // listening on lo, link-type EN10MB (Ethernet), snapshot length 262144 bytes
            if let Some(rest) = text.strip_prefix("listening on ") {
                let name = rest.split(", link-type").next().unwrap_or(rest);
                return Line::Started(format!("'{name}'"));
            }
            if text.starts_with("dropped privs to ") || text.starts_with("data link type ") {
                return Line::Note;
            }
            if let Some((n, rest)) = text.split_once(' ') {
                if let Some(n) = count(n) {
                    match rest {
                        "packet captured" | "packets captured" => return Line::Captured(n),
                        "packet received by filter" | "packets received by filter" => {
                            return Line::Note;
                        }
                        _ if rest.contains(" dropped by ") => return Line::Dropped(n, None),
                        _ => {}
                    }
                }
            }
            Line::Text(named, text)
        }
    }
}

/// What the program reported besides the packets.
#[derive(Debug, Default)]
struct Report {
    /// The program has got as far as naming the interfaces.
    started: bool,
    captured: Option<u64>,
    dropped: Vec<(String, u64)>,
    /// A message was passed on to the user.
    messages: bool,
    /// A message was about missing rights.
    rights: bool,
}

/// Reads up to the end of a line, which is not kept, and returns the bytes read. A carriage return
/// ends a line too: progress is written over itself with it, for hours without a line feed. Of a line
/// longer than [`LINE_SIZE`] the rest is left out.
fn read_line(from: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<usize> {
    line.clear();
    let mut total = 0;
    loop {
        let buf = match from.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let end = buf.iter().position(|b| matches!(b, b'\r' | b'\n'));
        let n = end.unwrap_or(buf.len());
        line.extend(
            buf.iter()
                .take(n.min(LINE_SIZE - line.len().min(LINE_SIZE))),
        );
        // `\r\n` is one end.
        let ends = match (buf.get(n), buf.get(n + 1)) {
            (Some(b'\r'), Some(b'\n')) => 2,
            (Some(_), _) => 1,
            (None, _) => 0,
        };
        let read = n + ends;
        let last = buf.is_empty();
        let feed = ends == 2 || buf.get(n) == Some(&b'\n');
        from.consume(read);
        total += read;
        // `\r` alone in front of a line makes no line of its own.
        if last || feed || (end.is_some() && !line.is_empty()) {
            return Ok(total);
        }
    }
}

/// The standard error of the program. It ends when the program does, even if a process that the
/// program started still holds it open.
#[cfg(unix)]
struct Messages {
    stderr: ChildStderr,
    /// Closed at the other end when the program has ended.
    ended: std::os::unix::net::UnixStream,
}

#[cfg(unix)]
impl Read for Messages {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use rustix::event::{PollFd, PollFlags, poll};
        let mut fds = [
            PollFd::new(&self.stderr, PollFlags::IN),
            PollFd::new(&self.ended, PollFlags::IN),
        ];
        rustix::io::retry_on_intr(|| poll(&mut fds, None))?;
        let [stderr, _] = fds;
        if stderr.revents().is_empty() {
            return Ok(0);
        }
        self.stderr.read(buf)
    }
}

/// Passes on what the program writes to its standard error.
fn forward(kind: Kind, stderr: impl Read, tool: &str, silent: bool, shared: &Mutex<Report>) {
    let mut interfaces = String::new();
    let mut stderr = BufReader::new(stderr);
    let mut line = Vec::new();
    while let Ok(1..) = read_line(&mut stderr, &mut line) {
        let line = String::from_utf8_lossy(&line);
        let line = classify(kind, &line);
        match &line {
            Line::Started(on) => {
                if !silent {
                    let _ = writeln!(io::stderr(), "Capturing on {on}");
                }
                interfaces.clone_from(on);
            }
            Line::Text(true, text) => {
                let _ = writeln!(io::stderr(), "{tool}: {text}");
            }
            Line::Text(false, text) => {
                let _ = writeln!(io::stderr(), "{text}");
            }
            _ => {}
        }
        let mut report = lock(shared);
        match line {
            Line::Started(_) => report.started = true,
            Line::Captured(n) => report.captured = Some(n),
            Line::Dropped(0, _) | Line::Note => {}
            Line::Dropped(n, name) => {
                let name = name.unwrap_or_else(|| interfaces.trim_matches('\''));
                report.dropped.push((name.to_owned(), n));
            }
            Line::Text(named, text) => {
                let lower = text.to_lowercase();
                report.rights |=
                    lower.contains("permission") || lower.contains("operation not permitted");
                // The dynamic linker has something to say sometimes, without the name.
                report.messages |= named;
            }
        }
    }
}

/// How a live capture ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaptureEnd {
    /// The program had begun with the capture. Otherwise the request was wrong.
    pub started: bool,
    /// Packets that the program captured, if it said so.
    pub captured: Option<u64>,
    /// Interfaces that lost packets, and how many.
    pub dropped: Vec<(String, u64)>,
    /// The exit code for a capture that failed, 0 if it did not. The reason has been printed.
    pub code: u8,
}

/// The request to stop.
#[derive(Clone, Copy)]
struct Stop {
    since: Instant,
    /// When it was last repeated.
    #[cfg(unix)]
    asked: Instant,
    /// When the program last wrote something.
    #[cfg(unix)]
    heard: Instant,
}

/// The running program, shared by the reader and by [`Capturer`].
struct Process {
    program: Program,
    child: Mutex<Child>,
    out: Mutex<Option<ChildStdout>>,
    /// The output has ended.
    ended: AtomicBool,
    /// [`Source`] holds output that has been read.
    holds: AtomicBool,
    /// When the last read found little.
    #[cfg(unix)]
    small_read: Mutex<Option<Instant>>,
    /// We have asked the program to stop.
    stopped: Mutex<Option<Stop>>,
    /// It still ran then, so how it ended says nothing.
    interrupted: AtomicBool,
    #[cfg(unix)]
    signals: crate::pipe::Signals,
    /// Our standard output, if the capture ends with its reader.
    #[cfg(unix)]
    follow_output: bool,
    /// When the present wait for output of the program began.
    #[cfg(windows)]
    waiting: Mutex<Option<Instant>>,
    /// A second Ctrl+C: what has not been read is given up.
    #[cfg(windows)]
    given_up: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Process {
    /// Asks the program to stop. It then writes out what it holds.
    fn stop(&self) {
        let now = Instant::now();
        let mut stopped = lock(&self.stopped);
        if stopped.is_none() {
            *stopped = Some(Stop {
                since: now,
                #[cfg(unix)]
                asked: now,
                #[cfg(unix)]
                heard: now,
            });
            self.terminate();
        }
    }

    /// Asks a program that has been asked to stop, and still runs, again from time to time.
    #[cfg(unix)]
    fn repeat_stop(&self) {
        if let Some(stop) = lock(&self.stopped).as_mut() {
            if stop.asked.elapsed() >= STOP_REPEAT {
                stop.asked = Instant::now();
                self.terminate();
            }
        }
    }

    fn terminate(&self) {
        let mut child = lock(&self.child);
        // A finished child is not reaped before `try_wait`, so the number is still its own.
        if let Ok(None) = child.try_wait() {
            self.interrupted.store(true, Ordering::Relaxed);
            #[cfg(unix)]
            let _ = rustix::process::kill_process(
                rustix::process::Pid::from_child(&child),
                rustix::process::Signal::TERM,
            );
            // Windows has no signal to send without unsafe code. What the program has written to
            // the pipe is still read. Ctrl+C comes from the console, not from here.
            #[cfg(not(unix))]
            let _ = child.kill();
        }
    }

    fn is_stopped(&self) -> bool {
        lock(&self.stopped).is_some()
    }

    fn kill(&self) {
        let _ = lock(&self.child).kill();
    }

    /// How long to wait for more from a stopped program before the next call, zero if it has been
    /// silent for too long, `None` if it was not stopped. One that takes too long in total is
    /// killed, so that its output ends.
    #[cfg(unix)]
    fn patience(&self) -> Option<Duration> {
        let stop = (*lock(&self.stopped))?;
        self.repeat_stop();
        if stop.since.elapsed() > STOP_TOTAL {
            self.kill();
        }
        Some(
            STOP_IDLE
                .saturating_sub(stop.heard.elapsed())
                .min(STOP_REPEAT),
        )
    }

    /// Whether the program was ended by us or by a signal that this process got as well: Ctrl+C
    /// while the program starts and does not handle it yet.
    fn was_interrupted(&self, status: ExitStatus) -> bool {
        #[cfg(windows)]
        if status.code() == Some(crate::console::ENDED_BY_CTRL_C) {
            return true;
        }
        // On Windows a program that we have ended has an exit code, too.
        if status.code().is_some() && (cfg!(unix) || status.success()) {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            // SIGHUP, SIGINT and SIGTERM.
            if matches!(status.signal(), Some(1 | 2 | 15))
                && (self.is_stopped() || self.signals.arrive_within(SAME_SIGNAL))
            {
                return true;
            }
        }
        self.interrupted.load(Ordering::Relaxed)
    }

    /// Whether the program has written something that has not been read, or has ended.
    #[cfg(unix)]
    fn has_more(&self) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        if self.holds.load(Ordering::Relaxed) {
            return true;
        }
        lock(&self.out).as_ref().is_some_and(|out| {
            let now = Timespec::default();
            poll(&mut [PollFd::new(out, PollFlags::IN)], Some(&now)).is_ok_and(|n| n > 0)
        })
    }

    /// Waits up to `time` until [`Self::read`] has something to do.
    #[cfg(unix)]
    fn wait_for_more(&self, time: Duration) -> bool {
        use rustix::event::{PollFd, PollFlags, poll};
        // A program that has been asked to stop has its own time limits, there.
        if self.holds.load(Ordering::Relaxed) || self.is_stopped() {
            return true;
        }
        let out = lock(&self.out);
        let Some(source) = out.as_ref() else {
            return true;
        };
        let stdout = io::stdout();
        let mut fds = vec![
            PollFd::new(self.signals.wake(), PollFlags::IN),
            PollFd::new(source, PollFlags::IN),
        ];
        if self.follow_output {
            fds.push(PollFd::new(&stdout, PollFlags::RDBAND));
        }
        let time = time.try_into().ok();
        rustix::io::retry_on_intr(|| poll(&mut fds, time.as_ref())).map_or(true, |n| n > 0)
    }

    /// Reads from the program. A signal stops the program, and reading goes on to the end of what
    /// it had captured.
    #[cfg(unix)]
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        use rustix::event::{PollFd, PollFlags, poll};
        let out = lock(&self.out);
        let Some(source) = out.as_ref().filter(|_| !buf.is_empty()) else {
            return Ok(0);
        };
        let give_up = || {
            self.kill();
            self.ended.store(true, Ordering::Relaxed);
            // The end of input here would diagnose a partly received record as corrupt.
            Err(io::Error::other(crate::Stopped))
        };
        let stdout = io::stdout();
        if lock(&self.small_read)
            .take()
            .is_some_and(|t| t.elapsed() < GATHER)
        {
            std::thread::sleep(GATHER);
        }
        let mut watch = self.follow_output;
        loop {
            let patience = self.patience();
            let mut fds = vec![
                PollFd::new(self.signals.wake(), PollFlags::IN),
                PollFd::new(source, PollFlags::IN),
            ];
            if watch && patience.is_none() {
                // A reader that goes away is reported whatever event is asked for, but macOS and
                // some BSDs look at a descriptor only if one is. Of the harmless events this is the
                // one that `tail -f` of the GNU coreutils asks for: a pipe never has it.
                fds.push(PollFd::new(&stdout, PollFlags::RDBAND));
            }
            // macOS does not end a wait for a socket whose reader goes away while something that the
            // reader has sent is unread. The next call reports it.
            let again = (cfg!(not(target_os = "linux")) && fds.len() > 2).then_some(LOOK_AGAIN);
            let timeout = patience.or(again).and_then(|left| left.try_into().ok());
            let ready = rustix::io::retry_on_intr(|| poll(&mut fds, timeout.as_ref()))?;
            if ready == 0 {
                if patience == Some(Duration::ZERO) {
                    return give_up();
                }
                continue;
            }
            let [signal, data, output @ ..] = fds.as_slice() else {
                return Ok(0);
            };
            let gone = PollFlags::HUP | PollFlags::ERR;
            if output.iter().any(|fd| fd.revents().intersects(gone)) {
                self.stop();
                continue;
            }
            // Urgent data that a socket has received would end every wait from now on.
            watch &= output.iter().all(|fd| fd.revents().is_empty());
            if !signal.revents().is_empty() {
                self.signals.clear()?;
                let again =
                    (*lock(&self.stopped)).is_some_and(|stop| stop.since.elapsed() >= STOP_AGAIN);
                if again {
                    return give_up();
                }
                self.stop();
                continue;
            }
            if data.revents().is_empty() {
                continue;
            }
            let n = rustix::io::retry_on_intr(|| rustix::io::read(source, &mut *buf))?;
            self.ended.store(n == 0, Ordering::Relaxed);
            // One that a signal ended, as Ctrl+C does before the program can handle it, may have
            // left a record unfinished. That is no damage to report.
            if n == 0 && self.wait().is_ok_and(|status| self.was_interrupted(status)) {
                return Err(io::Error::other(crate::Stopped));
            }
            if let Some(stop) = lock(&self.stopped).as_mut() {
                stop.heard = Instant::now();
            }
            *lock(&self.small_read) = (1..SMALL).contains(&n).then(Instant::now);
            return Ok(n);
        }
    }

    /// Reads from the program. Ctrl+C reaches it directly: both belong to the same console. It then
    /// writes out what it holds and ends, and [`watch_console`] sees to it that it does.
    #[cfg(windows)]
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut out = lock(&self.out);
        let Some(source) = out.as_mut().filter(|_| !buf.is_empty()) else {
            return Ok(0);
        };
        *lock(&self.waiting) = Some(Instant::now());
        let n = source.read(buf);
        *lock(&self.waiting) = None;
        let n = n?;
        let given_up = self.given_up.load(Ordering::Relaxed);
        self.ended.store(n == 0 || given_up, Ordering::Relaxed);
        // As on Unix: a record that the end of the program has cut is no damage to report.
        if given_up || (n == 0 && self.wait().is_ok_and(|status| self.was_interrupted(status))) {
            return Err(io::Error::other(crate::Stopped));
        }
        Ok(n)
    }

    /// Ctrl+C was pressed. The program has got it too, so that nothing is sent to it here.
    #[cfg(windows)]
    fn stop_by_console(&self) {
        lock(&self.stopped).get_or_insert(Stop {
            since: Instant::now(),
        });
    }

    /// Ends a program that got Ctrl+C and still runs, if it is silent or takes too long, as
    /// [`Self::patience`] does on Unix. What it has written can still be read.
    #[cfg(windows)]
    fn limit_stop(&self) {
        let Some(stop) = *lock(&self.stopped) else {
            return;
        };
        let silent =
            (*lock(&self.waiting)).is_some_and(|since| since.max(stop.since).elapsed() > STOP_IDLE);
        if silent || stop.since.elapsed() > STOP_TOTAL {
            self.terminate();
        }
    }

    /// Waits for the program, which has closed its output. One that stays is stopped, then killed.
    fn wait(&self) -> io::Result<ExitStatus> {
        let start = Instant::now();
        loop {
            if let Some(status) = lock(&self.child).try_wait()? {
                return Ok(status);
            }
            if start.elapsed() > STOP_IDLE * 2 {
                self.kill();
                return lock(&self.child).wait();
            }
            if start.elapsed() > STOP_IDLE {
                self.stop();
            }
            // After Ctrl+C dumpcap can stay when it has written everything (observed with a named pipe
            // that stays open).
            #[cfg(windows)]
            if start.elapsed() > STAY && self.is_stopped() {
                self.terminate();
            }
            #[cfg(unix)]
            self.repeat_stop();
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// Looks for Ctrl+C as long as the capture is being read. The first one ends it, and what the program
/// had captured is read and reported. A second one, at least [`STOP_AGAIN`] later, gives up the rest
/// of the packets. The next one after that, or after the capture, ends this process, but not one that
/// follows the last within [`STOP_AGAIN`]: rows and statistics are being written, and a key
/// that is held down repeats itself.
#[cfg(windows)]
fn watch_console(process: &std::sync::Weak<Process>, keys: &crate::console::Keys) {
    let mut first: Option<Instant> = None;
    let mut last = None;
    loop {
        let pressed = keys.take();
        if pressed {
            last = Some(Instant::now());
        }
        let process = process.upgrade();
        if let Some(process) = &process {
            if pressed && first.is_none() {
                first = last;
                process.stop_by_console();
            } else if pressed && first.is_some_and(|first| first.elapsed() >= STOP_AGAIN) {
                process.given_up.store(true, Ordering::Relaxed);
                process.terminate();
            }
            process.limit_stop();
        }
        let over = process.is_none_or(|process| process.given_up.load(Ordering::Relaxed));
        if over && last.is_none_or(|last: Instant| last.elapsed() >= STOP_AGAIN) {
            return keys.release();
        }
        std::thread::sleep(crate::console::LOOK);
    }
}

/// The output of the program, read in large pieces: the capture reader asks for 4 KiB at a time
/// as long as that holds its next record.
struct Source {
    process: Arc<Process>,
    buf: Vec<u8>,
    /// What has been read and not passed on.
    left: std::ops::Range<usize>,
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left.is_empty() {
            self.left = 0..self.process.read(&mut self.buf)?;
        }
        let from = self.buf.get(self.left.clone()).unwrap_or_default();
        let n = from.len().min(buf.len());
        for (to, byte) in buf.iter_mut().zip(from) {
            *to = *byte;
        }
        self.left.start += n;
        self.process
            .holds
            .store(!self.left.is_empty(), Ordering::Relaxed);
        Ok(n)
    }
}

/// A running capture program. Dropping it kills the program if it still runs, so that no path out
/// of a run leaves it behind.
pub(crate) struct Capturer {
    process: Arc<Process>,
    report: Arc<Mutex<Report>>,
    /// The report is complete.
    reported: Receiver<()>,
    /// Closed to end the thread that reads the messages.
    #[cfg(unix)]
    messages: Option<std::os::unix::net::UnixStream>,
    tool: &'static str,
    /// [`Self::stop`] has been called.
    asked: Cell<bool>,
}

impl Drop for Capturer {
    fn drop(&mut self) {
        lock(&self.process.out).take();
        let mut child = lock(&self.process.child);
        // Both do nothing for a program that has been waited for.
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Capturer {
    /// Starts the capture. `tool` is the name in front of messages.
    ///
    /// # Errors
    /// No program is installed, it cannot do what was asked, or it cannot be started.
    fn start(options: &CaptureOptions, tool: &'static str) -> Result<Self, String> {
        let program = find()?;
        let args = capture_args(program.kind, options)?;
        let from_stdin = options.interfaces.iter().any(|i| i.name == "-");
        // Before the program starts, so that no signal can end this process alone.
        #[cfg(unix)]
        let signals =
            crate::pipe::Signals::new().map_err(|e| format!("cannot watch for signals: {e}"))?;
        #[cfg(windows)]
        let keys =
            crate::console::Keys::new().map_err(|e| format!("cannot watch for Ctrl+C: {e}"))?;
        let mut command = Command::new(&program.path);
        command
            .args(args)
            .stdin(if from_stdin {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| cannot_run(&program, &e))?;
        let (out, stderr) = (child.stdout.take(), child.stderr.take());
        // 64 KiB hold a few hundred full frames. More of them wait here, and not in the kernel
        // buffer that drops packets, while this process does not run.
        #[cfg(target_os = "linux")]
        if let Some(out) = &out {
            let _ = rustix::pipe::fcntl_setpipe_size(out, PIPE_SIZE);
        }
        let (sender, reported) = channel();
        let report = Arc::new(Mutex::new(Report::default()));
        #[cfg(unix)]
        let (messages, ended) = std::os::unix::net::UnixStream::pair().map_err(|e| {
            let _ = child.kill();
            let _ = child.wait();
            format!("cannot make a socket: {e}")
        })?;
        let kind = program.kind;
        let silent = options.silent;
        // From here on `Drop` ends the program.
        let capturer = Self {
            process: Arc::new(Process {
                program,
                child: Mutex::new(child),
                out: Mutex::new(out),
                ended: AtomicBool::new(false),
                holds: AtomicBool::new(false),
                #[cfg(unix)]
                small_read: Mutex::new(None),
                stopped: Mutex::new(None),
                interrupted: AtomicBool::new(false),
                #[cfg(unix)]
                signals,
                #[cfg(unix)]
                follow_output: options.follow_output && crate::pipe::is_pipe(io::stdout()),
                #[cfg(windows)]
                waiting: Mutex::new(None),
                #[cfg(windows)]
                given_up: AtomicBool::new(false),
            }),
            report: Arc::clone(&report),
            reported,
            #[cfg(unix)]
            messages: Some(messages),
            tool,
            asked: Cell::new(false),
        };
        if let Some(stderr) = stderr {
            #[cfg(unix)]
            let stderr = Messages { stderr, ended };
            std::thread::Builder::new()
                .name("capture-messages".into())
                .spawn(move || {
                    forward(kind, stderr, tool, silent, &report);
                    let _ = sender.send(());
                })
                .map_err(|e| format!("cannot start a thread: {e}"))?;
        }
        #[cfg(windows)]
        {
            let process = Arc::downgrade(&capturer.process);
            std::thread::Builder::new()
                .name("capture-console".into())
                .spawn(move || watch_console(&process, &keys))
                .map_err(|e| format!("cannot start a thread: {e}"))?;
        }
        Ok(capturer)
    }

    fn source(&self) -> Box<dyn Read> {
        Box::new(Source {
            process: Arc::clone(&self.process),
            buf: vec![0; READ_SIZE],
            left: 0..0,
        })
    }

    /// The program has captured as many packets as it was asked for, or no more are wanted.
    pub(crate) fn stop(&self, counted: bool) {
        self.asked.set(true);
        // After `count` packets it ends by itself. SIGTERM does not disturb that, but the way to
        // stop it elsewhere would.
        let ends = self.process.ended.load(Ordering::Relaxed) || (counted && !cfg!(unix));
        if !ends {
            self.process.stop();
        }
    }

    /// Whether more can be read without waiting. Unknown on Windows, and then `false`.
    pub(crate) fn has_more(&self) -> bool {
        #[cfg(unix)]
        return self.process.has_more();
        #[cfg(not(unix))]
        false
    }

    /// See [`Reader::wait_for_more`].
    #[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
    #[cfg_attr(not(unix), allow(unused_variables, clippy::unused_self))]
    pub(crate) fn wait_for_more(&self, time: Duration) -> Option<bool> {
        #[cfg(unix)]
        return Some(self.process.wait_for_more(time));
        #[cfg(not(unix))]
        None
    }

    /// Stops the program if it still runs, reads what is left, and tells how it went.
    #[cfg_attr(not(unix), allow(unused_mut))]
    pub(crate) fn end(mut self) -> CaptureEnd {
        if !self.asked.get() {
            self.stop(false);
        }
        let process = &self.process;
        if !process.ended.load(Ordering::Relaxed) {
            let mut rest = vec![0; 64 * 1024];
            while matches!(process.read(&mut rest), Ok(n) if n > 0) {}
        }
        lock(&process.out).take();
        let status = process.wait();
        // The key that ended the program may not have been looked for yet.
        #[cfg(windows)]
        if status.as_ref().is_ok_and(|status| !status.success()) {
            std::thread::sleep(crate::console::LOOK * 2);
        }
        // Everything has been written by now. The thread needs no time to speak of, unless a process
        // that the program started keeps writing messages.
        #[cfg(unix)]
        drop(self.messages.take());
        let _ = self.reported.recv_timeout(Duration::from_secs(1));
        let report = std::mem::take(&mut *lock(&self.report));
        let interrupted =
            process.interrupted.load(Ordering::Relaxed) || (cfg!(windows) && process.is_stopped());
        let name = process.program.kind.name();
        let path = process.program.path.display();
        let mut stderr = io::stderr();
        let tool = self.tool;
        let code = match status {
            Ok(status) if status.success() => 0,
            // Stopped in a hurry, or before it was ready for it.
            Ok(status) if process.was_interrupted(status) => 0,
            Ok(_) if interrupted && !report.messages => 0,
            // tshark 4.2.2 exits with 255 when its dumpcap is killed.
            Ok(status) if status.code().is_none() => {
                let _ = writeln!(stderr, "{tool}: {name} died: {status}");
                255
            }
            Ok(status) => {
                if !report.messages {
                    let _ = writeln!(stderr, "{tool}: {name} failed ({status})");
                }
                if report.rights && process.program.kind == Kind::Tcpdump {
                    let _ = writeln!(
                        stderr,
                        "Run {tool} with sudo:\n  {}\nor give {name} the rights:\n  \
                         Linux: sudo setcap cap_net_raw,cap_net_admin=eip {path}\n  \
                         macOS: read access to /dev/bpf* (the Wireshark installer's ChmodBPF sets it up)",
                        with_sudo()
                    );
                }
                1
            }
            Err(e) => {
                let _ = writeln!(stderr, "{tool}: cannot wait for {name}: {e}");
                1
            }
        };
        CaptureEnd {
            started: report.started,
            captured: report.captured,
            dropped: report.dropped,
            code,
        }
    }
}

/// The command of this run with `sudo` in front, for a shell. It has the whole path of the program:
/// on Linux `sudo` looks in directories of its own, and `~/.local/bin` is not one of them.
fn with_sudo() -> String {
    let mut args = std::env::args_os();
    let name = args.next().unwrap_or_default();
    let program = std::env::current_exe().map_or(name, PathBuf::into_os_string);
    std::iter::once(program)
        .chain(args)
        .fold("sudo".to_owned(), |command, word| {
            command + " " + &shell_word(&word.to_string_lossy())
        })
}

/// `text` as one word of a POSIX shell.
fn shell_word(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=,@%+".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        return text.to_owned();
    }
    format!("'{}'", text.replace('\'', r"'\''"))
}

fn cannot_run(program: &Program, e: &io::Error) -> String {
    let path = program.path.display();
    if program.kind == Kind::Dumpcap && e.kind() == io::ErrorKind::PermissionDenied {
        return format!(
            "cannot run {path}: {e}\nOn Debian and Ubuntu only members of the wireshark group may \
             run it. Add yourself with\n  sudo usermod -a -G wireshark $USER\nand log in again, or \
             use sudo:\n  {}",
            with_sudo()
        );
    }
    format!("cannot run {path}: {e}")
}

/// Starts a live capture. Packets come out of the reader as they arrive. SIGINT, SIGTERM and
/// SIGHUP end the capture like the end of a file. Call [`Reader::end_capture`] after the last
/// frame. A capture that fails to start looks empty, and `end_capture` tells that it failed.
///
/// `tool` is the name in front of messages on the standard error.
///
/// # Errors
/// The message and the kind of failure: no program, a request it cannot fulfil, or output that is
/// not a capture.
pub fn open_live(
    options: &CaptureOptions,
    tool: &'static str,
) -> Result<Reader, (String, OpenFailure)> {
    let capturer = Capturer::start(options, tool).map_err(|e| (e, OpenFailure::Io))?;
    let name = capturer.process.program.kind.name();
    let empty = || {
        CaptureReader::sequential(Box::new(io::empty()) as Box<dyn Read>)
            .map_err(|e| (e.to_string(), OpenFailure::Io))
    };
    // A pipe gets the first record at once only when it is read as a sequence.
    let inner = match CaptureReader::sequential(capturer.source()) {
        Ok(inner) => inner,
        // Stopped before the capture had begun.
        Err(OpenError::Io(e)) if crate::is_stopped(&e) => empty()?,
        // Ended by the same signal as this process, in the middle of the header.
        Err(OpenError::Format(_)) if capturer.process.is_stopped() => empty()?,
        Err(OpenError::Io(e)) => {
            return Err((format!("Error reading from {name}: {e}"), OpenFailure::Io));
        }
        Err(OpenError::Format(e)) => {
            return Err((
                format!("The output of {name} isn't a capture ({e})"),
                OpenFailure::Format,
            ));
        }
    };
    Ok(Reader {
        inner,
        end: None,
        stats: None,
        stop_offset: None,
        live: Some(capturer),
    })
}

/// Captures into the files of `options.ring`, which `dumpcap` writes itself, until a condition is
/// met or a signal arrives.
///
/// # Errors
/// As for [`open_live`], or the standard output cannot be written.
pub fn capture_files(options: &CaptureOptions, tool: &'static str) -> Result<CaptureEnd, String> {
    let capturer = Capturer::start(options, tool)?;
    // Only `-b printname:stdout` writes something here.
    let mut out = crate::live_output();
    let mut buf = [0; 4096];
    loop {
        match capturer.process.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out
                .write_all(buf.get(..n).unwrap_or_default())
                .and_then(|()| out.flush())
                .map_err(|e| format!("write error: {e}"))?,
            Err(e) if crate::is_stopped(&e) => break,
            Err(e) => return Err(format!("Error reading from dumpcap: {e}")),
        }
    }
    Ok(capturer.end())
}

/// Runs the program for a list and returns what it printed.
fn list(program: &Program, args: &[OsString]) -> Result<(String, String), String> {
    let output = Command::new(&program.path)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| cannot_run(program, &e))?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let (out, err) = (text(&output.stdout), text(&output.stderr));
    if output.status.success() {
        return Ok((out, err));
    }
    // Lines of others come before the message: warnings of the dynamic linker, for example.
    let name = program.kind.name();
    let text = format!("\n{err}");
    let message = match text.split_once(&format!("\n{name}: ")) {
        Some((before, message)) => {
            for line in before.lines().skip(1) {
                let _ = writeln!(io::stderr(), "{line}");
            }
            message.trim()
        }
        None => err.trim(),
    };
    Err(if message.is_empty() {
        format!("{name} failed ({})", output.status)
    } else {
        message.to_owned()
    })
}

/// The interfaces to capture on (`-D`), one per line with its number.
///
/// # Errors
/// No program is installed, or it failed.
pub fn list_interfaces() -> Result<String, String> {
    let program = find()?;
    let (out, _) = list(&program, &["-D".into()])?;
    Ok(match program.kind {
        Kind::Dumpcap => out,
        Kind::Tcpdump => out.lines().map(tcpdump_interface).collect(),
    })
}

/// `1.lo [Up, Running, Loopback]` as `dumpcap` writes it: `1. lo (Loopback)`.
fn tcpdump_interface(line: &str) -> String {
    let (number, rest) = line.split_once('.').unwrap_or(("", line));
    let (name, flags) = rest
        .strip_suffix(']')
        .and_then(|rest| rest.rsplit_once(" ["))
        .unwrap_or((rest, ""));
    let loopback = !name.contains(" (") && flags.split(", ").any(|flag| flag == "Loopback");
    let suffix = if loopback { " (Loopback)" } else { "" };
    format!("{number}. {name}{suffix}\n")
}

/// The link-layer types of the interfaces (`-L`), or of the default one if none is given.
///
/// # Errors
/// No program is installed, or it cannot tell.
pub fn list_link_types(interfaces: &[Interface]) -> Result<String, String> {
    let program = find()?;
    let kind = program.kind;
    if kind == Kind::Dumpcap {
        let mut args: Vec<OsString> = vec!["-L".into()];
        for interface in interfaces {
            interface_args(kind, interface, &mut args);
        }
        return Ok(list(&program, &args)?.0);
    }
    if interfaces.is_empty() {
        return Err("-L needs -i <interface>, because dumpcap was not found".to_owned());
    }
    let mut text = String::new();
    for interface in interfaces {
        let mut args: Vec<OsString> = vec!["-L".into()];
        interface_args(kind, interface, &mut args);
        let (out, err) = list(&program, &args)?;
        let name = &interface.name;
        text.extend([
            "Data link types of interface ",
            name,
            " (use option -y to set):\n",
        ]);
        // Releases differ in the stream that they use.
        for line in out.lines().chain(err.lines()) {
            if line.starts_with("  ") {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(args: &[OsString]) -> Vec<&str> {
        args.iter().filter_map(|a| a.to_str()).collect()
    }

    fn on(name: &str) -> Interface {
        Interface {
            name: name.into(),
            ..Interface::default()
        }
    }

    #[test]
    fn words_for_a_shell() {
        for (text, word) in [
            (
                "/home/me/.local/bin/oxishark",
                "/home/me/.local/bin/oxishark",
            ),
            ("-Tfields", "-Tfields"),
            ("", "''"),
            ("tcp port 80", "'tcp port 80'"),
            ("$(id)", "'$(id)'"),
            ("it's", r"'it'\''s'"),
        ] {
            assert_eq!(shell_word(text), word);
        }
    }

    #[test]
    fn values_stay_arguments_of_their_own() {
        let hostile = Interface {
            name: "-z reboot".into(),
            filter: Some("-w /etc/passwd; $(id)".into()),
            snaplen: Some(0),
            link_type: Some("-D".into()),
            buffer: Some(4),
            no_promiscuous: true,
            monitor: true,
        };
        let options = CaptureOptions {
            interfaces: vec![hostile],
            count: Some(3),
            ..CaptureOptions::default()
        };
        let dumpcap = capture_args(Kind::Dumpcap, &options).unwrap();
        assert_eq!(
            words(&dumpcap),
            [
                "-q",
                "-i",
                "-z reboot",
                "-s",
                "0",
                "-y",
                "-D",
                "-B",
                "4",
                "-f",
                "-w /etc/passwd; $(id)",
                "-p",
                "-I",
                "-w",
                "-",
                "-c",
                "3"
            ]
        );
        let tcpdump = capture_args(Kind::Tcpdump, &options).unwrap();
        assert_eq!(
            words(&tcpdump),
            [
                "-U",
                "-i",
                "-z reboot",
                "-s",
                "0",
                "-y",
                "-D",
                "-B",
                "4096",
                "-p",
                "-I",
                "-w",
                "-",
                "-c",
                "3",
                "--",
                "-w /etc/passwd; $(id)"
            ]
        );
    }

    #[test]
    fn tcpdump_refuses_what_only_dumpcap_can_do() {
        let base = CaptureOptions {
            interfaces: vec![on("lo")],
            ..CaptureOptions::default()
        };
        assert!(capture_args(Kind::Tcpdump, &base).is_ok());
        let several = CaptureOptions {
            interfaces: vec![on("lo"), on("eth0")],
            ..base.clone()
        };
        let stdin = CaptureOptions {
            interfaces: vec![on("-")],
            ..base.clone()
        };
        let stop = CaptureOptions {
            stop: vec!["duration:1".into()],
            ..base.clone()
        };
        let ring = CaptureOptions {
            ring: Some(RingFiles::default()),
            ..base
        };
        for options in [several, stdin, stop, ring] {
            let message = capture_args(Kind::Tcpdump, &options).unwrap_err();
            assert!(message.contains("needs dumpcap"), "{message}");
            assert!(capture_args(Kind::Dumpcap, &options).is_ok());
        }
    }

    #[test]
    fn messages_of_the_programs() {
        let dumpcap = |line| classify(Kind::Dumpcap, line);
        assert_eq!(
            dumpcap("Capturing on 'Loopback: lo' and 'any'"),
            Line::Started("'Loopback: lo' and 'any'".into())
        );
        assert_eq!(dumpcap("File: -"), Line::Note);
        assert_eq!(dumpcap("Packets: 4 "), Line::Note);
        assert_eq!(dumpcap("Packets captured: 13"), Line::Captured(13));
        assert_eq!(
            dumpcap(
                "Packets received/dropped on interface 'Loopback: lo': 13/2 (pcap:0/dumpcap:0/flushed:2/ps_ifdrop:0) (86.7%)"
            ),
            Line::Dropped(2, Some("lo"))
        );
        assert_eq!(
            dumpcap("dumpcap: There is no device named \"x\"."),
            Line::Text(true, "There is no device named \"x\".")
        );
        let tcpdump = |line| classify(Kind::Tcpdump, line);
        assert_eq!(
            tcpdump(
                "tcpdump: listening on lo, link-type EN10MB (Ethernet), snapshot length 262144 bytes"
            ),
            Line::Started("'lo'".into())
        );
        assert_eq!(tcpdump("1 packet captured"), Line::Captured(1));
        assert_eq!(tcpdump("24 packets received by filter"), Line::Note);
        assert_eq!(
            tcpdump("5 packets dropped by kernel"),
            Line::Dropped(5, None)
        );
        assert_eq!(
            tcpdump("tcpdump: can't parse filter expression: syntax error"),
            Line::Text(true, "can't parse filter expression: syntax error")
        );
        assert_eq!(
            tcpdump("(socket: Operation not permitted)"),
            Line::Text(false, "(socket: Operation not permitted)")
        );
    }

    #[test]
    fn carriage_returns_end_lines_and_empty_lines_stay() {
        let mut input = &b"a\n\rPackets: 1 \rPackets: 2 \rFile: x\n\nb\r\nc"[..];
        let (mut lines, mut line) = (Vec::new(), Vec::new());
        while let Ok(1..) = read_line(&mut input, &mut line) {
            lines.push(String::from_utf8(line.clone()).unwrap());
        }
        assert_eq!(
            lines,
            ["a", "Packets: 1 ", "Packets: 2 ", "File: x", "", "b", "c"]
        );
    }

    #[test]
    fn tcpdump_interfaces_look_like_those_of_dumpcap() {
        assert_eq!(tcpdump_interface("1.eth0 [Up, Running]"), "1. eth0\n");
        assert_eq!(
            tcpdump_interface("2.lo [Up, Running, Loopback]"),
            "2. lo (Loopback)\n"
        );
        assert_eq!(
            tcpdump_interface("3.any (Pseudo-device that captures on all interfaces) [Up]"),
            "3. any (Pseudo-device that captures on all interfaces)\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn programs_come_from_absolute_directories_only() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("oxishark-find-{}", std::process::id()));
        let dir = |name: &str| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        };
        let install = |dir: &Path, name: &str, mode: u32| {
            let path = dir.join(name);
            std::fs::write(&path, "").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let (empty, first, second) = (dir("empty"), dir("first"), dir("second"));
        std::fs::create_dir_all(empty.join("dumpcap")).unwrap(); // no file
        install(&first, "tcpdump", 0o755);
        install(&first, "dumpcap", 0o644); // no program
        install(&second, "dumpcap", 0o750);
        let path = std::env::join_paths([&empty, &first, &second]).unwrap();
        // dumpcap first, wherever tcpdump is.
        let found = search(Some(&path), &[]).unwrap();
        assert_eq!(
            (found.kind, found.path),
            (Kind::Dumpcap, second.join("dumpcap"))
        );
        let found = search(Some(first.as_os_str()), &[]).unwrap();
        assert_eq!(
            (found.kind, found.path),
            (Kind::Tcpdump, first.join("tcpdump"))
        );
        assert!(search(Some(empty.as_os_str()), &[]).is_none());
        assert!(search(None, std::slice::from_ref(&second)).is_some());
        // Tests run in the directory of the crate.
        let up = "../".repeat(std::env::current_dir().unwrap().components().count());
        let relative = format!("{up}{}", second.strip_prefix("/").unwrap().display());
        assert!(is_program(&Path::new(&relative).join("dumpcap")));
        for unsafe_path in [relative.as_str(), "", ".", "::."] {
            assert!(search(Some(OsStr::new(unsafe_path)), &[]).is_none());
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_program_that_may_not_be_run_names_the_group() {
        let program = Program {
            kind: Kind::Dumpcap,
            path: "/usr/bin/dumpcap".into(),
        };
        let message = cannot_run(&program, &io::ErrorKind::PermissionDenied.into());
        assert!(message.contains("wireshark group"), "{message}");
        let message = cannot_run(&program, &io::ErrorKind::NotFound.into());
        assert!(!message.contains("wireshark group"), "{message}");
    }
}
