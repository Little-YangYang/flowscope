//! User-space view of the kernel flow table.
//!
//! [`FlowTable`] wraps the shared `FLOWS` eBPF hash map, turning raw
//! [`FlowKey`]/[`FlowStats`] pairs into ergonomic [`Flow`] records and evicting
//! flows that have gone idle for longer than a configured timeout.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::Result;
use aya::maps::{HashMap as AyaHashMap, MapData};
use flowscope_common::{FlowKey, FlowStats, FAMILY_V4};
use serde::Serialize;

/// A decoded, user-facing snapshot of one unidirectional flow.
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

/// Build a [`SocketAddr`] from one 16-byte address slot, a port in network
/// order, and the key's address family.
fn socket_addr(addr: &[u8; 16], port_be: u16, family: u8) -> SocketAddr {
    let port = u16::from_be(port_be);
    if family == FAMILY_V4 {
        let ip = Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
        SocketAddr::new(IpAddr::V4(ip), port)
    } else {
        let ip = Ipv6Addr::from(*addr);
        SocketAddr::new(IpAddr::V6(ip), port)
    }
}

/// Decode a raw kernel key/stats pair into a [`Flow`].
fn decode(key: &FlowKey, stats: &FlowStats) -> Flow {
    Flow {
        src: socket_addr(&key.src_addr, key.src_port, key.family),
        dst: socket_addr(&key.dst_addr, key.dst_port, key.family),
        protocol: key.protocol,
        packets: stats.packets,
        bytes: stats.bytes,
        syn: stats.syn,
        fin: stats.fin,
        rst: stats.rst,
        last_seen_ns: stats.last_seen_ns,
    }
}

/// Owns the kernel `FLOWS` map and exposes snapshot / eviction operations.
pub struct FlowTable {
    map: AyaHashMap<MapData, FlowKey, FlowStats>,
    idle_timeout: Duration,
}

impl FlowTable {
    pub fn new(map: AyaHashMap<MapData, FlowKey, FlowStats>, idle_timeout: Duration) -> Self {
        Self { map, idle_timeout }
    }

    /// Decode every live flow currently held in the kernel map.
    pub fn snapshot(&self) -> Result<Vec<Flow>> {
        let mut flows = Vec::new();
        for entry in self.map.iter() {
            let (key, stats) = entry?;
            flows.push(decode(&key, &stats));
        }
        Ok(flows)
    }

    /// Remove flows whose `last_seen_ns` is older than `now_ns - idle_timeout`.
    ///
    /// Stale keys are collected during iteration and removed afterwards, since
    /// mutating the map while iterating it is not supported.
    pub fn evict_idle(&mut self, now_ns: u64) -> Result<usize> {
        let cutoff = now_ns.saturating_sub(self.idle_timeout.as_nanos() as u64);
        let mut stale: Vec<FlowKey> = Vec::new();
        for entry in self.map.iter() {
            let (key, stats) = entry?;
            if stats.last_seen_ns < cutoff {
                stale.push(key);
            }
        }
        for key in &stale {
            self.map.remove(key)?;
        }
        Ok(stale.len())
    }
}

/// Current value of the monotonic clock in nanoseconds, matching the kernel's
/// `bpf_ktime_get_ns()` time base used for `last_seen_ns`.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec and CLOCK_MONOTONIC is always
    // available on Linux.
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}
