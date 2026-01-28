//! User-space view of the kernel flow table.
//!
//! The eBPF side keeps a `HashMap<FlowKey, FlowStats>` keyed by the 5-tuple in
//! network byte order. This module owns that map from user space, decodes raw
//! keys into typed [`Flow`] records, and expires flows that have gone quiet.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use anyhow::Result;
use aya::maps::{HashMap as AyaHashMap, MapData};
use flowscope_common::{FlowKey, FlowStats};
use serde::Serialize;

/// A decoded, owned snapshot of one unidirectional flow.
#[derive(Clone, Debug, Serialize)]
pub struct Flow {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub protocol: u8,
    pub packets: u64,
    pub bytes: u64,
    pub syn: u32,
    pub fin: u32,
    pub rst: u32,
    pub last_seen_ns: u64,
}

impl Flow {
    /// Decode a raw kernel `(key, stats)` pair into a typed flow record.
    ///
    /// The IPv4 `FlowKey` stores addresses and ports in network byte order, so
    /// we flip them back to host order and wrap them as `SocketAddr::V4`.
    fn decode(key: &FlowKey, stats: &FlowStats) -> Self {
        let src = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(u32::from_be(key.src_addr)),
            u16::from_be(key.src_port),
        ));
        let dst = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(u32::from_be(key.dst_addr)),
            u16::from_be(key.dst_port),
        ));
        Self {
            src,
            dst,
            protocol: key.protocol,
            packets: stats.packets,
            bytes: stats.bytes,
            syn: stats.syn,
            fin: stats.fin,
            rst: stats.rst,
            last_seen_ns: stats.last_seen_ns,
        }
    }

    /// Source IP without the port, handy for per-host aggregation.
    pub fn src_ip(&self) -> IpAddr {
        self.src.ip()
    }
}

/// Owns the kernel `FLOWS` map and applies an idle-eviction policy on top of it.
pub struct FlowTable {
    map: AyaHashMap<MapData, FlowKey, FlowStats>,
    idle_timeout: Duration,
}

impl FlowTable {
    /// Wrap a taken `FLOWS` map; flows idle longer than `idle_timeout` are
    /// dropped by [`FlowTable::evict_idle`].
    pub fn new(map: AyaHashMap<MapData, FlowKey, FlowStats>, idle_timeout: Duration) -> Self {
        Self { map, idle_timeout }
    }

    /// Decode every live entry into an owned [`Flow`].
    pub fn snapshot(&self) -> Result<Vec<Flow>> {
        let mut flows = Vec::new();
        for entry in self.map.iter() {
            let (key, stats) = entry?;
            flows.push(Flow::decode(&key, &stats));
        }
        Ok(flows)
    }

    /// Remove flows whose `last_seen_ns` is older than `now_ns - idle_timeout`.
    ///
    /// Stale keys are collected during iteration first, then removed afterwards,
    /// since mutating the map mid-iteration is not supported. Returns how many
    /// flows were evicted.
    pub fn evict_idle(&mut self, now_ns: u64) -> Result<usize> {
        let cutoff = now_ns.saturating_sub(self.idle_timeout.as_nanos() as u64);
        let mut stale: Vec<FlowKey> = Vec::new();
        for entry in self.map.iter() {
            let (key, stats) = entry?;
            if stats.last_seen_ns < cutoff {
                stale.push(key);
            }
        }
        let mut removed = 0;
        for key in &stale {
            if self.map.remove(key).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// Current value of the monotonic clock in nanoseconds.
///
/// Matches the kernel's `bpf_ktime_get_ns()` clock domain (`CLOCK_MONOTONIC`),
/// so comparisons against `FlowStats::last_seen_ns` are meaningful.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable `timespec` for the duration of the call.
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}
