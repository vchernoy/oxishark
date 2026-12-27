//! Ctrl+C on Windows, for a live capture.
//!
//! The console sends it to every program that runs in it, so the capture program gets it too. It
//! arrives here as the SIGINT of the C runtime library, on a thread of its own, and only sets a
//! flag: a blocked read of a pipe cannot wait for anything else without unsafe code.
//!
//! Ctrl+Break is left alone and ends the process. The runtime library has one signal, SIGBREAK, for that key,
//! for a console window that is closed and for a user who logs off, and the last must not stop a
//! capture that runs as a service.
use signal_hook::SigId;
use signal_hook::consts::SIGINT;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// The exit code of a program that Ctrl+C has ended: `STATUS_CONTROL_C_EXIT`, 0xC000013A.
pub(super) const ENDED_BY_CTRL_C: i32 = -0x3FFF_FEC6;

/// How often to look at the flag.
pub(super) const LOOK: Duration = Duration::from_millis(50);

/// What all captures of the process share.
struct Shared {
    /// The next Ctrl+C ends the process.
    released: Arc<AtomicBool>,
    /// How many captures there have been.
    captures: u64,
}

static SHARED: Mutex<Option<Shared>> = Mutex::new(None);

/// From [`Keys::new`] on, Ctrl+C no longer ends this process, until [`Keys::release`] or the drop.
pub(super) struct Keys {
    pressed: Arc<AtomicBool>,
    registration: SigId,
    capture: u64,
}

impl Keys {
    pub(super) fn new() -> io::Result<Self> {
        let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
        let shared = if let Some(shared) = &mut *shared {
            shared
        } else {
            // Until a capture has begun.
            let released = Arc::new(AtomicBool::new(true));
            // It stays registered: without an action Ctrl+C would be ignored from then on.
            signal_hook::flag::register_conditional_shutdown(
                SIGINT,
                ENDED_BY_CTRL_C,
                Arc::clone(&released),
            )?;
            shared.insert(Shared {
                released,
                captures: 0,
            })
        };
        let pressed = Arc::default();
        let registration = signal_hook::flag::register(SIGINT, Arc::clone(&pressed))?;
        shared.captures += 1;
        shared.released.store(false, Ordering::Relaxed);
        Ok(Self {
            pressed,
            registration,
            capture: shared.captures,
        })
    }

    /// Whether it was pressed since the last call.
    pub(super) fn take(&self) -> bool {
        self.pressed.swap(false, Ordering::Relaxed)
    }

    /// Lets the next one end the process, unless another capture has begun since.
    pub(super) fn release(&self) {
        let shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(shared) = shared.as_ref().filter(|s| s.captures == self.capture) {
            shared.released.store(true, Ordering::Relaxed);
        }
    }
}

impl Drop for Keys {
    /// Also for a capture that could not be started, which nobody watches.
    fn drop(&mut self) {
        self.release();
        signal_hook::low_level::unregister(self.registration);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn released() -> bool {
        let shared = SHARED.lock().unwrap();
        shared.as_ref().unwrap().released.load(Ordering::Relaxed)
    }

    #[test]
    fn a_later_capture_takes_the_key_back() {
        let first = Keys::new().unwrap();
        first.release();
        assert!(released());
        let second = Keys::new().unwrap();
        assert!(!released());
        first.release();
        assert!(!released());
        // Would end the tests if it were released.
        signal_hook::low_level::raise(SIGINT).unwrap();
        assert!(second.take() && !second.take());
        // Neither does the end of an older one, but that of the last one does without `release`.
        drop(first);
        assert!(!released());
        drop(second);
        assert!(released());
    }
}
