//! A stand-in for `dumpcap.exe` on Windows, for ctrl_c.py, which compiles it with `rustc` alone.
//!
//! It writes the pcap file `FAKE_SOURCE` to its standard output, all but the last packets, creates
//! the file `FAKE_READY` and then waits, as a quiet interface would. `FAKE_MODE` tells what Ctrl+C does:
//! `flush` writes the rest and ends, as dumpcap does; `stays` closes its output then, but goes on
//! running, as dumpcap does at a named pipe; `deaf` ignores it; `fails` ends at once with exit code 1
//! and no message; `dies` leaves half a record and has no handler for it; `early` has none either and writes nothing before.
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static PRESSED: AtomicBool = AtomicBool::new(false);

extern "system" fn on_key(_: u32) -> i32 {
    PRESSED.store(true, Ordering::SeqCst);
    1
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(handler: extern "system" fn(u32) -> i32, add: i32) -> i32;
    fn GetStdHandle(which: u32) -> isize;
    fn CloseHandle(handle: isize) -> i32;
}

fn wait() {
    // Never for ever, whatever becomes of the test.
    for _ in 0..3000 {
        if PRESSED.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn main() {
    let env = |name| std::env::var(name).expect(name);
    let mode = env("FAKE_MODE");
    if matches!(mode.as_str(), "flush" | "stays" | "deaf" | "fails") {
        assert_ne!(unsafe { SetConsoleCtrlHandler(on_key, 1) }, 0);
    }
    let ready = || std::fs::write(env("FAKE_READY"), "").expect("FAKE_READY");
    eprintln!("Capturing on 'Fake'");
    if mode == "early" {
        ready();
        return wait();
    }
    let data = std::fs::read(env("FAKE_SOURCE")).expect("FAKE_SOURCE");
    let mut ends = vec![24];
    while let Some(length) = data.get(ends[ends.len() - 1] + 8..).and_then(|d| d.first_chunk()) {
        ends.push(ends[ends.len() - 1] + 16 + u32::from_le_bytes(*length) as usize);
    }
    let packets = ends.len() - 1;
    let held = match mode.as_str() {
        "flush" | "stays" => ends[packets - 5],
        "dies" => ends[packets - 1] + 20,
        _ => data.len(),
    };
    let mut out = std::io::stdout();
    out.write_all(&data[..held]).expect("stdout");
    out.flush().expect("stdout");
    ready();
    wait();
    if mode == "fails" {
        std::process::exit(1);
    }
    if mode == "deaf" {
        std::thread::sleep(Duration::from_secs(60));
    }
    // Some time later than oxishark sees the key.
    std::thread::sleep(Duration::from_millis(700));
    out.write_all(&data[held..]).expect("stdout");
    out.flush().expect("stdout");
    eprintln!("Packets captured: {packets}");
    eprintln!("Packets received/dropped on interface 'Fake': {packets}/0 (100.0%)");
    if mode == "stays" {
        const STD_OUTPUT_HANDLE: u32 = -11_i32 as u32;
        assert_ne!(unsafe { CloseHandle(GetStdHandle(STD_OUTPUT_HANDLE)) }, 0);
        std::thread::sleep(Duration::from_secs(60));
    }
}
