#![no_main]
mod capgen;
use libfuzzer_sys::fuzz_target;
use oxishark_core::{ChunkParser, Poll, read_capture};

// The streaming (pipe) state machine driven by an arbitrary script: the input is `script ‖ 0xff ‖
// capture`; the script says how many bytes to feed before each poll, when to call `wanted`,
// `spare`/`commit` and `finish`, and whether to keep polling after the end. The frames must be the
// ones `read_capture` finds in the capture, however the script splits it, and no step may panic.
fuzz_target!(|data: &[u8]| {
    let at = data.iter().position(|&b| b == 0xff).unwrap_or(data.len());
    let (script, rest) = data.split_at(at);
    let capture = rest.get(1..).unwrap_or(&[]);
    let whole = read_capture(capture);
    let mut p = ChunkParser::new();
    let mut fed = 0usize;
    let mut frames = 0usize;
    let mut sc = script.iter().cycle();
    let mut finished = false;
    let mut ended = false;
    for _ in 0..(capture.len() * 2 + 64) {
        let op = sc.next().copied().unwrap_or(0);
        match p.poll() {
            Ok(Poll::Frame) => {
                frames += 1;
                let _ = p.frame();
                let _ = p.precision();
            }
            Ok(Poll::End) => {
                ended = true;
                // Polling again, feeding or finishing after the end must be harmless.
                let _ = p.poll();
                p.feed(&[op]);
                p.finish();
                break;
            }
            Err(_) => break,
            Ok(Poll::NeedInput) => {
                let _ = p.wanted();
                if fed >= capture.len() {
                    if !finished || op & 1 == 0 {
                        p.finish();
                        finished = true;
                    }
                    continue;
                }
                let n = (1 + usize::from(op) * usize::from(sc.next().copied().unwrap_or(1)) % 700).min(capture.len() - fed);
                if op & 0x80 != 0 {
                    // spare/commit path: write straight into the buffer.
                    let room = p.spare();
                    let k = room.len().min(n);
                    room[..k].copy_from_slice(&capture[fed..fed + k]);
                    p.commit(k);
                    fed += k;
                } else {
                    p.feed(&capture[fed..fed + n]);
                    fed += n;
                }
            }
        }
    }
    if ended {
        if let Ok(cap) = whole {
            assert_eq!(frames, cap.frames.len());
            assert_eq!(p.warning(), cap.warning.as_deref());
        }
    }
});
