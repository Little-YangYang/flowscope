//! Offline aggregation over decoded [`Flow`] records: top talkers and the
//! heaviest individual flows.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::Serialize;

use crate::flow::Flow;

/// Traffic totals attributed to a single source host.
#[derive(Clone, Debug, Serialize)]
pub struct HostTotal {
    pub addr: IpAddr,
    pub packets: u64,
    pub bytes: u64,
}

/// Aggregate flows by source IP and return the `n` busiest hosts by byte count.
pub fn top_talkers(flows: &[Flow], n: usize) -> Vec<HostTotal> {
    let mut by_host: HashMap<IpAddr, HostTotal> = HashMap::new();
    for flow in flows {
        let addr = flow.src.ip();
        let entry = by_host.entry(addr).or_insert(HostTotal {
            addr,
            packets: 0,
            bytes: 0,
        });
        entry.packets += flow.packets;
        entry.bytes += flow.bytes;
    }
    let mut totals: Vec<HostTotal> = by_host.into_values().collect();
    totals.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    totals.truncate(n);
    totals
}

/// Return references to the `n` flows carrying the most bytes, descending.
pub fn top_flows_by_bytes(flows: &[Flow], n: usize) -> Vec<&Flow> {
    let mut refs: Vec<&Flow> = flows.iter().collect();
    refs.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    refs.truncate(n);
    refs
}
