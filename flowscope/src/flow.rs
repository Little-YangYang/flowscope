//! User-space view of the kernel flow table.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::Result;
use aya::maps::{HashMap as AyaHashMap, MapData};
use flowscope_common::{FlowKey, FlowStats, FAMILY_V4};
use serde::Serialize;

/// A single unidirectional flow, decoded from a [`FlowKey`]/[`FlowStats`] pair
/// into host-native types ready for display or serialisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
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

/// Build a [`Flow`] from the raw kernel key/value pair.
///
/// Addresses and ports are stored in network byte order in the key. For an
/// IPv4 family the first four address octets hold the address and the rest are
/// zero; for IPv6 all sixteen octets are significant.
pub fn decode(key: &FlowKey, stats: &FlowStats) -> Flow {
    let src = socket_addr(key.family, &key.src_addr, key.src_port);
    let dst = socket_addr(key.family, &key.dst_addr, key.dst_port);
    Flow {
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

fn socket_addr(family: u8, addr: &[u8; 16], port_be: u16) -> SocketAddr {
    let port = u16::from_be(port_be);
    if family == FAMILY_V4 {
        let octets = [addr[0], addr[1], addr[2], addr[3]];
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*addr)), port)
    }
}

/// Owns the kernel `FLOWS` map plus the idle threshold used for eviction.
pub struct FlowTable {
    map: AyaHashMap<MapData, FlowKey, FlowStats>,
    idle_timeout: Duration,
}

impl FlowTable {
    pub fn new(map: AyaHashMap<MapData, FlowKey, FlowStats>, idle_timeout: Duration) -> Self {
        Self { map, idle_timeout }
    }

    /// Decode every live entry into a [`Flow`].
    pub fn snapshot(&self) -> Result<Vec<Flow>> {
        let mut flows = Vec::new();
        for entry in self.map.iter() {
            let (key, stats) = entry?;
            flows.push(decode(&key, &stats));
        }
        Ok(flows)
    }

    /// Remove flows whose last-seen timestamp is older than `idle_timeout`
    /// relative to `now_ns`, returning the number evicted.
    ///
    /// Keys are collected during iteration and removed afterwards so we never
    /// mutate the map while a borrow is live.
    pub fn evict_idle(&mut self, now_ns: u64) -> Result<usize> {
        let cutoff = now_ns.saturating_sub(self.idle_timeout.as_nanos() as u64);
        let mut stale: Vec<FlowKey> = Vec::new();
        for entry in self.map.iter() {
            let (key, stats) = entry?;
            if stats.last_seen_ns < cutoff {
                stale.push(key);
            }
        }
        let removed = stale.len();
        for key in stale {
            self.map.remove(&key)?;
        }
        Ok(removed)
    }
}

/// A monotonic clock reading in nanoseconds, matching the kernel's
/// `bpf_ktime_get_ns` time base closely enough for idle comparisons.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowscope_common::FAMILY_V6;

    fn stats() -> FlowStats {
        let mut s = FlowStats::new(1500, 42);
        s.packets = 3;
        s.syn = 1;
        s
    }

    #[test]
    fn decodes_ipv4_key() {
        let mut key = FlowKey::zeroed();
        key.src_addr[..4].copy_from_slice(&[192, 168, 0, 1]);
        key.dst_addr[..4].copy_from_slice(&[10, 0, 0, 5]);
        key.src_port = 1234u16.to_be();
        key.dst_port = 80u16.to_be();
        key.protocol = 6;
        key.family = FAMILY_V4;

        let flow = decode(&key, &stats());
        assert_eq!(
            flow.src,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 1234)
        );
        assert_eq!(
            flow.dst,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 80)
        );
        assert_eq!(flow.protocol, 6);
        assert_eq!(flow.packets, 3);
        assert_eq!(flow.syn, 1);
    }

    #[test]
    fn decodes_ipv6_key() {
        let addr = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ];
        let mut key = FlowKey::zeroed();
        key.src_addr = addr;
        key.dst_addr = addr;
        key.src_port = 443u16.to_be();
        key.dst_port = 443u16.to_be();
        key.protocol = 17;
        key.family = FAMILY_V6;

        let flow = decode(&key, &stats());
        let expected = Ipv6Addr::from(addr);
        assert_eq!(flow.src, SocketAddr::new(IpAddr::V6(expected), 443));
        assert_eq!(flow.dst, SocketAddr::new(IpAddr::V6(expected), 443));
        assert_eq!(flow.protocol, 17);
    }
}
