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

/// Address family discriminant used by [`FlowKey`], [`PacketEvent`] and
/// [`DnsEvent`].
pub const FAMILY_V4: u8 = 4;
pub const FAMILY_V6: u8 = 6;

/// Maximum number of raw DNS question bytes copied into a [`DnsEvent`].
pub const DNS_NAME_CAP: usize = 192;

/// Maximum number of frame bytes copied into a [`CaptureEvent`].
pub const CAP_SNAPLEN: usize = 256;

/// 5-tuple identifying a unidirectional flow.
///
/// Used directly as an eBPF hash-map key, so it must be `repr(C)` and free of
/// implicit padding the verifier could leave uninitialised. Addresses and
/// ports are stored in network byte order; user space converts on display.
/// For IPv4 the four octets occupy the first four bytes of `src_addr`/
/// `dst_addr` and the remainder is zero; for IPv6 all sixteen bytes are used.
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

/// Combined packet/byte counter for one protocol bucket. Replacing the two
/// separate `PACKETS`/`BYTES` maps with one `PerCpuArray<ProtoCounter>` lets
/// the data path do a single map lookup per packet instead of two.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProtoCounter {
    pub packets: u64,
    pub bytes: u64,
}

/// A single packet's metadata, streamed from the kernel to user space through
/// a ring buffer. 56 bytes, 8-byte aligned, no implicit padding.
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

/// A DNS question/answer summary, streamed over a dedicated ring buffer.
///
/// `qname` holds the raw DNS label-format bytes copied straight off the wire;
/// user space decodes them with [`crate`]-external helpers. No `Debug` derive
/// because the embedded array exceeds the 32-element derive limit.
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

/// A sampled raw frame, streamed over the capture ring buffer for pcap export.
///
/// `data` holds up to [`CAP_SNAPLEN`] bytes of the captured Ethernet frame;
/// `orig_len` is the true on-wire length, `cap_len` the number of bytes
/// actually copied. No `Debug` derive because the embedded array exceeds the
/// 32-element derive limit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CaptureEvent {
    pub timestamp_ns: u64,
    pub orig_len: u16,
    pub cap_len: u16,
    pub _pad: [u8; 4],
    pub data: [u8; CAP_SNAPLEN],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowStats {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ProtoCounter {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for PacketEvent {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for DnsEvent {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for CaptureEvent {}
