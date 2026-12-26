//! Ctrl+C and Ctrl+Break on Windows, for a live capture.
//!
//! The console sends them to every program that runs in it, so the capture program gets them too.
//! They arrive here as the signals of the C runtime library, on a thread of their own, and only set
//! a flag: a blocked read of a pipe cannot wait for anything else without unsafe code.
use signal_hook::consts::SIGINT;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// `SIGBREAK` of the C runtime library: Ctrl+Break.
const SIGBREAK: i32 = 21;

/// The exit code of a program that Ctrl+C has ended: `STATUS_CONTROL_C_EXIT`, 0xC000013A.
pub(super) const ENDED_BY_CTRL_C: i32 = -0x3FFF_FEC6;

/// How often to look at the flag.
pub(super) const LOOK: Duration = Duration::from_millis(50);

/// From [`Keys::new`] on, Ctrl+C and Ctrl+Break no longer end this process, until
/// [`Keys::release`].
pub(super) struct Keys {
    pressed: Arc<AtomicBool>,
    /// The next one ends the process.
    released: Arc<AtomicBool>,
}

impl Keys {
    pub(super) fn new() -> io::Result<Self> {
        let keys = Self {
            pressed: Arc::default(),
            released: Arc::default(),
        };
        // They stay registered: without a handler the keys would be ignored from then on.
        for signal in [SIGINT, SIGBREAK] {
            signal_hook::flag::register_conditional_shutdown(
                signal,
                ENDED_BY_CTRL_C,
                Arc::clone(&keys.released),
            )?;
            signal_hook::flag::register(signal, Arc::clone(&keys.pressed))?;
        }
        Ok(keys)
    }

    /// Whether one of them was pressed since the last call.
    pub(super) fn take(&self) -> bool {
        self.pressed.swap(false, Ordering::Relaxed)
    }

    /// Lets the next one end the process.
    pub(super) fn release(&self) {
        self.released.store(true, Ordering::Relaxed);
    }
}
