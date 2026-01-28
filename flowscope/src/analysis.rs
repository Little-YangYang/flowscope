//! Lightweight, allocation-friendly analytics over a flow snapshot.
//!
//! Everything here operates on a borrowed `&[Flow]` produced by
//! [`crate::flow::FlowTable::snapshot`], so it stays decoupled from the kernel
//! maps and is trivial to unit-test.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::Serialize;

use crate::flow::Flow;

/// Per-host traffic totals, aggregated across all of a host's source flows.
#[derive(Clone, Debug, Serialize)]
pub struct HostTotal {
    pub addr: IpAddr,
    pub packets: u64,
    pub bytes: u64,
}

/// Aggregate flows by source IP and return the `n` heaviest talkers by bytes.
///
/// Ties are broken by packet count, then by address, so the ordering is stable
/// across runs over the same data.
pub fn top_talkers(flows: &[Flow], n: usize) -> Vec<HostTotal> {
    let mut by_host: HashMap<IpAddr, HostTotal> = HashMap::new();
    for f in flows {
        let entry = by_host.entry(f.src_ip()).or_insert(HostTotal {
            addr: f.src_ip(),
            packets: 0,
            bytes: 0,
        });
        entry.packets += f.packets;
        entry.bytes += f.bytes;
    }

    let mut totals: Vec<HostTotal> = by_host.into_values().collect();
    totals.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.packets.cmp(&a.packets))
            .then_with(|| a.addr.cmp(&b.addr))
    });
    totals.truncate(n);
    totals
}

/// Borrow the `n` flows carrying the most bytes, heaviest first.
pub fn top_flows_by_bytes(flows: &[Flow], n: usize) -> Vec<&Flow> {
    let mut refs: Vec<&Flow> = flows.iter().collect();
    refs.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| b.packets.cmp(&a.packets)));
    refs.truncate(n);
    refs
}
