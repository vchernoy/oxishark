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
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long a stopped program may stay silent before it is killed.
const STOP_IDLE: Duration = Duration::from_secs(3);
/// How long a stopped program may take in total.
#[cfg(unix)]
const STOP_TOTAL: Duration = Duration::from_secs(10);
/// A second signal this long after the first one stops at once. Sooner, both have one cause:
/// `timeout` signals the process and then its group.
#[cfg(unix)]
const STOP_AGAIN: Duration = Duration::from_millis(500);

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
    /// pcap files instead of pcapng.
    pub pcap: bool,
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
                if ring.pcap {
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
            line.strip_prefix("dumpcap: ")
                .map_or(Line::Text(false, line), |text| Line::Text(true, text))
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
/// ends a line too: progress is written over itself with it, for hours without a line feed.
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
        line.extend(buf.iter().take(n));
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

/// Passes on what the program writes to its standard error.
fn forward(kind: Kind, stderr: ChildStderr, tool: &str, silent: bool) -> Report {
    let mut report = Report::default();
    let mut interfaces = String::new();
    let mut stderr = BufReader::new(stderr);
    let mut line = Vec::new();
    while let Ok(1..) = read_line(&mut stderr, &mut line) {
        let line = String::from_utf8_lossy(&line);
        match classify(kind, &line) {
            Line::Started(on) => {
                report.started = true;
                if !silent {
                    let _ = writeln!(io::stderr(), "Capturing on {on}");
                }
                interfaces = on;
            }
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
                let _ = if named {
                    writeln!(io::stderr(), "{tool}: {text}")
                } else {
                    writeln!(io::stderr(), "{text}")
                };
                report.messages |= !text.is_empty();
            }
        }
    }
    report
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
    /// When we asked the program to stop.
    stopped: Mutex<Option<Instant>>,
    /// It still ran then, so how it ended says nothing.
    interrupted: AtomicBool,
    #[cfg(unix)]
    signals: crate::pipe::Signals,
    /// Our standard output, if the capture ends with its reader.
    #[cfg(unix)]
    follow_output: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Process {
    /// Asks the program to stop, once. It then writes out what it holds.
    fn stop(&self) {
        let mut stopped = lock(&self.stopped);
        if stopped.is_some() {
            return;
        }
        *stopped = Some(Instant::now());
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
            // the pipe is still read.
            #[cfg(not(unix))]
            let _ = child.kill();
        }
    }

    fn kill(&self) {
        let _ = lock(&self.child).kill();
    }

    /// How long to wait for more from a stopped program, `None` if it was not stopped. One that
    /// takes too long in total is killed, so that its output ends.
    #[cfg(unix)]
    fn patience(&self) -> Option<Duration> {
        let since = (*lock(&self.stopped))?;
        if since.elapsed() > STOP_TOTAL {
            self.kill();
        }
        Some(STOP_IDLE)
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
            Err(io::Error::other(crate::pipe::Stopped))
        };
        let stdout = io::stdout();
        if lock(&self.small_read)
            .take()
            .is_some_and(|t| t.elapsed() < GATHER)
        {
            std::thread::sleep(GATHER);
        }
        loop {
            let patience = self.patience();
            let mut fds = vec![
                PollFd::new(self.signals.wake(), PollFlags::IN),
                PollFd::new(source, PollFlags::IN),
            ];
            if self.follow_output && patience.is_none() {
                // No event is asked for: a reader that goes away is reported anyway.
                fds.push(PollFd::new(&stdout, PollFlags::empty()));
            }
            let timeout = patience.and_then(|left| left.try_into().ok());
            let ready = rustix::io::retry_on_intr(|| poll(&mut fds, timeout.as_ref()))?;
            if ready == 0 {
                return give_up();
            }
            let [signal, data, output @ ..] = fds.as_slice() else {
                return Ok(0);
            };
            let gone = PollFlags::HUP | PollFlags::ERR;
            if output.iter().any(|fd| fd.revents().intersects(gone)) {
                self.stop();
                continue;
            }
            if !signal.revents().is_empty() {
                self.signals.clear()?;
                let again = (*lock(&self.stopped)).is_some_and(|t| t.elapsed() >= STOP_AGAIN);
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
            *lock(&self.small_read) = (1..SMALL).contains(&n).then(Instant::now);
            return Ok(n);
        }
    }

    /// Reads from the program. Ctrl+C reaches it directly: both belong to the same console.
    #[cfg(not(unix))]
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut out = lock(&self.out);
        let Some(source) = out.as_mut().filter(|_| !buf.is_empty()) else {
            return Ok(0);
        };
        let n = source.read(buf)?;
        self.ended.store(n == 0, Ordering::Relaxed);
        Ok(n)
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
            std::thread::sleep(Duration::from_millis(2));
        }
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
    report: Receiver<Report>,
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
        let (sender, report) = channel();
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
            }),
            report,
            tool,
            asked: Cell::new(false),
        };
        if let Some(stderr) = stderr {
            std::thread::Builder::new()
                .name("capture-messages".into())
                .spawn(move || {
                    let _ = sender.send(forward(kind, stderr, tool, silent));
                })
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

    /// Stops the program if it still runs, reads what is left, and tells how it went.
    pub(crate) fn end(self) -> CaptureEnd {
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
        // Everything has been written by now, unless a process that the program started still
        // holds its standard error.
        let report = self
            .report
            .recv_timeout(Duration::from_secs(1))
            .unwrap_or_default();
        let interrupted = process.interrupted.load(Ordering::Relaxed);
        let name = process.program.kind.name();
        let path = process.program.path.display();
        let mut stderr = io::stderr();
        let tool = self.tool;
        let code = match status {
            Ok(status) if status.success() => 0,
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
                        "Run {tool} with sudo, or give {name} the rights:\n  \
                         Linux: sudo setcap cap_net_raw,cap_net_admin=eip {path}\n  \
                         macOS: read access to /dev/bpf* (the Wireshark installer's ChmodBPF sets it up)"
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

fn cannot_run(program: &Program, e: &io::Error) -> String {
    let path = program.path.display();
    if program.kind == Kind::Dumpcap && e.kind() == io::ErrorKind::PermissionDenied {
        return format!(
            "cannot run {path}: {e}\nOn Debian and Ubuntu only members of the wireshark group may \
             run it. Add yourself with\n  sudo usermod -a -G wireshark $USER\nand log in again, or \
             use sudo."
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
    // A pipe gets the first record at once only when it is read as a sequence.
    let inner = match CaptureReader::sequential(capturer.source()) {
        Ok(inner) => inner,
        // Stopped before the capture had begun.
        Err(OpenError::Io(e)) if crate::is_stopped(&e) => {
            CaptureReader::sequential(Box::new(io::empty()) as Box<dyn Read>)
                .map_err(|e| (e.to_string(), OpenFailure::Io))?
        }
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
    let mut buf = [0; 4096];
    loop {
        match capturer.process.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut out = io::stdout();
                out.write_all(buf.get(..n).unwrap_or_default())
                    .and_then(|()| out.flush())
                    .map_err(|e| format!("write error: {e}"))?;
            }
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
    let name = program.kind.name();
    let message = err.trim();
    let message = message
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(": "))
        .unwrap_or(message);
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
