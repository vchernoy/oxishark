//! A read-only server for packet captures over the Model Context Protocol (MCP), for AI agents
//! without a shell (`docs/mcp.md`).
//!
//! [`tools`] answers the questions, with every answer bounded in size ([`answer`]); [`files`] keeps
//! them inside one folder; [`pass`] bounds the time of a reading; [`rpc`] is the protocol.

pub mod answer;
pub mod files;
pub mod pass;
pub mod rpc;
pub mod text;
pub mod tools;
