//! flowscope user-space library.
//!
//! The binary is a thin wrapper that loads and attaches the eBPF program and
//! drives the runtime loop; all of the reusable logic lives in these modules so
//! it can be exercised by unit and integration tests without a kernel.

pub mod analysis;
pub mod cli;
pub mod config;
pub mod dns;
pub mod flow;
pub mod metrics;
pub mod output;
pub mod pcap;

pub use analysis::{top_flows_by_bytes, top_talkers, HostTotal};
pub use cli::{Args, Format};
pub use config::Settings;
pub use flow::{Flow, FlowTable};
pub use output::render;
