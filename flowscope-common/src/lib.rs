//! Types and constants shared between the flowscope eBPF programs and the
//! user-space loader.
//!
//! The crate is `no_std` when built for the eBPF target, and pulls in `std`
//! (so it can implement `aya::Pod`) when built for user space via the `user`
//! feature.
#![cfg_attr(not(feature = "user"), no_std)]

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

/// 5-tuple identifying a unidirectional IPv4 flow.
///
/// Used directly as an eBPF hash-map key, so it must be `repr(C)` and free of
/// implicit padding the verifier could leave uninitialised. Addresses and
/// ports are stored in network byte order; user space converts on display.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FlowKey {
    pub src_addr: u32,
    pub dst_addr: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: [u8; 3],
}

impl FlowKey {
    pub const fn zeroed() -> Self {
        Self {
            src_addr: 0,
            dst_addr: 0,
            src_port: 0,
            dst_port: 0,
            protocol: 0,
            _pad: [0; 3],
        }
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}
