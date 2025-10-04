//! Types and constants shared between the flowscope eBPF programs and the
//! user-space loader.
#![no_std]

/// Network interface used when none is supplied on the command line.
pub const DEFAULT_IFACE: &str = "eth0";
