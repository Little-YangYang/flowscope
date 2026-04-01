//! Aggregations computed over a snapshot of the flow table.

use std::net::IpAddr;

use serde::Serialize;

use crate::flow::Flow;

/// Per-host traffic totals, aggregated across every flow originating from a
/// single source IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct HostTotal {
    pub addr: IpAddr,
    pub packets: u64,
    pub bytes: u64,
}

/// The `n` busiest source hosts by byte volume, descending.
///
/// Flows are bucketed by their source IP (port is ignored), summed, then sorted
/// by bytes with the address as a stable tie-breaker, and finally truncated to
/// `n` entries.
pub fn top_talkers(flows: &[Flow], n: usize) -> Vec<HostTotal> {
    let mut totals: Vec<HostTotal> = Vec::new();

    for flow in flows {
        let addr = flow.src.ip();
        if let Some(existing) = totals.iter_mut().find(|h| h.addr == addr) {
            existing.packets += flow.packets;
            existing.bytes += flow.bytes;
        } else {
            totals.push(HostTotal {
                addr,
                packets: flow.packets,
                bytes: flow.bytes,
            });
        }
    }

    totals.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.addr.cmp(&b.addr)));
    totals.truncate(n);
    totals
}

/// The `n` flows carrying the most bytes, descending.
pub fn top_flows_by_bytes(flows: &[Flow], n: usize) -> Vec<&Flow> {
    let mut refs: Vec<&Flow> = flows.iter().collect();
    refs.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    refs.truncate(n);
    refs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn flow(src_ip: [u8; 4], src_port: u16, packets: u64, bytes: u64) -> Flow {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(src_ip)), src_port);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80);
        Flow {
            src,
            dst,
            protocol: 6,
            packets,
            bytes,
            syn: 0,
            fin: 0,
            rst: 0,
            last_seen_ns: 0,
        }
    }

    #[test]
    fn aggregates_by_source_ip_ignoring_port() {
        // Two flows from the same host on different source ports collapse.
        let flows = vec![
            flow([1, 1, 1, 1], 1000, 2, 200),
            flow([1, 1, 1, 1], 1001, 3, 300),
        ];
        let talkers = top_talkers(&flows, 10);
        assert_eq!(talkers.len(), 1);
        assert_eq!(talkers[0].addr, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(talkers[0].packets, 5);
        assert_eq!(talkers[0].bytes, 500);
    }

    #[test]
    fn orders_by_bytes_descending() {
        let flows = vec![
            flow([1, 1, 1, 1], 1000, 1, 100),
            flow([2, 2, 2, 2], 1000, 1, 900),
            flow([3, 3, 3, 3], 1000, 1, 500),
        ];
        let talkers = top_talkers(&flows, 10);
        let addrs: Vec<IpAddr> = talkers.iter().map(|h| h.addr).collect();
        assert_eq!(
            addrs,
            vec![
                IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
                IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3)),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            ]
        );
    }

    #[test]
    fn truncates_to_n() {
        let flows = vec![
            flow([1, 1, 1, 1], 1000, 1, 100),
            flow([2, 2, 2, 2], 1000, 1, 900),
            flow([3, 3, 3, 3], 1000, 1, 500),
        ];
        let talkers = top_talkers(&flows, 2);
        assert_eq!(talkers.len(), 2);
        assert_eq!(talkers[0].addr, IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)));
        assert_eq!(talkers[1].addr, IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3)));
    }

    #[test]
    fn top_flows_picks_heaviest() {
        let flows = vec![
            flow([1, 1, 1, 1], 1000, 1, 100),
            flow([2, 2, 2, 2], 1000, 1, 900),
        ];
        let top = top_flows_by_bytes(&flows, 1);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].bytes, 900);
    }
}
