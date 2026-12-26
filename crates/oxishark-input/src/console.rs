//! Ctrl+C on Windows, for a live capture.
//!
//! The console sends it to every program that runs in it, so the capture program gets it too. It
//! arrives here as the SIGINT of the C runtime library, on a thread of its own, and only sets a
//! flag: a blocked read of a pipe cannot wait for anything else without unsafe code.
//!
//! Ctrl+Break is left alone and ends the process. The runtime library has one signal, SIGBREAK, for that key,
//! for a console window that is closed and for a user who logs off, and the last must not stop a
//! capture that runs as a service.
use signal_hook::consts::SIGINT;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The exit code of a program that Ctrl+C has ended: `STATUS_CONTROL_C_EXIT`, 0xC000013A.
pub(super) const ENDED_BY_CTRL_C: i32 = -0x3FFF_FEC6;

/// How often to look at the flag.
pub(super) const LOOK: Duration = Duration::from_millis(50);

/// From [`Keys::new`] on, Ctrl+C no longer ends this process, until [`Keys::release`].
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
        // They stay registered: without an action Ctrl+C would be ignored from then on.
        signal_hook::flag::register_conditional_shutdown(
            SIGINT,
            ENDED_BY_CTRL_C,
            Arc::clone(&keys.released),
        )?;
        signal_hook::flag::register(SIGINT, Arc::clone(&keys.pressed))?;
        Ok(keys)
    }

    /// Whether it was pressed since the last call.
    pub(super) fn take(&self) -> bool {
        self.pressed.swap(false, Ordering::Relaxed)
    }

    /// Lets the next one end the process.
    pub(super) fn release(&self) {
        self.released.store(true, Ordering::Relaxed);
    }
}
