//! Types and constants shared between the flowscope eBPF programs and the
//! user-space loader.
#![no_std]

/// Network interface used when none is supplied on the command line.
pub const DEFAULT_IFACE: &str = "eth0";

/// Number of L4 protocol buckets we account separately.
pub const MAX_PROTOS: u32 = 4;

pub const PROTO_TCP: u32 = 0;
pub const PROTO_UDP: u32 = 1;
pub const PROTO_ICMP: u32 = 2;
pub const PROTO_OTHER: u32 = 3;

/// Human-readable label for each protocol bucket, indexed by the constants
/// above.
pub const PROTO_NAMES: [&str; 4] = ["tcp", "udp", "icmp", "other"];
