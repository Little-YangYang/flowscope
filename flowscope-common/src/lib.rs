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

/// TCP control-flag bits, as packed into `PacketEvent::tcp_flags`.
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// Address-family tag stored alongside the 16-byte address slots, so the same
/// key/event layout can carry IPv4 and IPv6 flows.
pub const FAMILY_V4: u8 = 4;
pub const FAMILY_V6: u8 = 6;

/// Maximum number of raw QNAME bytes copied off the wire into a [`DnsEvent`].
///
/// A power of two so the eBPF copy loop can mask its index with
/// `i & (DNS_NAME_CAP - 1)` and stay verifier-friendly.
pub const DNS_NAME_CAP: usize = 192;

/// 5-tuple identifying a unidirectional flow, IPv4 or IPv6.
///
/// Used directly as an eBPF hash-map key, so it must be `repr(C)` and free of
/// implicit padding the verifier could leave uninitialised. Addresses are 16
/// bytes wide; an IPv4 address occupies the first four bytes with the rest
/// zeroed and `family` set to [`FAMILY_V4`]. Addresses and ports are stored in
/// network byte order; user space converts on display.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FlowKey {
    pub src_addr: [u8; 16],
    pub dst_addr: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub family: u8,
    pub _pad: [u8; 2],
}

impl FlowKey {
    pub const fn zeroed() -> Self {
        Self {
            src_addr: [0; 16],
            dst_addr: [0; 16],
            src_port: 0,
            dst_port: 0,
            protocol: 0,
            family: 0,
            _pad: [0; 2],
        }
    }
}

/// Per-flow counters maintained in the kernel and read back by user space.
///
/// `syn`/`fin`/`rst` count the number of TCP segments on the flow carrying
/// that control flag, which is enough to spot scans and half-open connections.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FlowStats {
    pub packets: u64,
    pub bytes: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub syn: u32,
    pub fin: u32,
    pub rst: u32,
    pub _pad: u32,
}

impl FlowStats {
    /// Initial stats for a freshly observed flow of `bytes` bytes at `now_ns`.
    pub const fn new(bytes: u64, now_ns: u64) -> Self {
        Self {
            packets: 1,
            bytes,
            first_seen_ns: now_ns,
            last_seen_ns: now_ns,
            syn: 0,
            fin: 0,
            rst: 0,
            _pad: 0,
        }
    }
}

/// A single packet's metadata, streamed from the kernel to user space through
/// a ring buffer. Carries a 16-byte address pair plus a `family` tag so IPv4
/// and IPv6 packets share one fixed 56-byte layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PacketEvent {
    pub timestamp_ns: u64,
    pub src_addr: [u8; 16],
    pub dst_addr: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub len: u16,
    pub protocol: u8,
    pub tcp_flags: u8,
    pub family: u8,
    pub _pad: [u8; 7],
}

/// A DNS question observed on UDP port 53, streamed over its own ring buffer.
///
/// `qname` holds the raw label-format bytes copied verbatim from the wire (up
/// to [`DNS_NAME_CAP`]); user space decodes them into a dotted name. No `Debug`
/// derive: the embedded array is wider than the 32-element auto-derive limit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsEvent {
    pub timestamp_ns: u64,
    pub src_addr: [u8; 16],
    pub dst_addr: [u8; 16],
    pub txn_id: u16,
    pub qtype: u16,
    pub qclass: u16,
    pub qname_len: u16,
    pub family: u8,
    pub is_response: u8,
    pub _pad: [u8; 6],
    pub qname: [u8; DNS_NAME_CAP],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowStats {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for PacketEvent {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for DnsEvent {}
