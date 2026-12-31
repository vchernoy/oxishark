//! The stages of `stream_run`, the streaming run of `-r`. One coordinator in `main.rs` owns the
//! reader, the conversation table, the writers and the exit status; these modules hold the parts
//! that do not need to own any of them:
//! - [`setup`]: the order of the preflight steps and what the output asks of each frame;
//! - [`frame`]: the steps of one frame that restart or skip it (`-M`, `-2`);
//! - [`row`]: the rows of the output from the dissected fields of one frame;
//! - [`finish`]: the end of the run, normal or after a read error.
//!
//! The order of the calls, the messages and the exit statuses are those of the coordinator and are
//! pinned by `tests/stream_run_contract.rs`.

pub(crate) mod finish;
pub(crate) mod frame;
pub(crate) mod row;
pub(crate) mod setup;
