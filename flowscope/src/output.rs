//! Report rendering in either a human-readable table or JSON.

use serde::Serialize;

use crate::analysis::HostTotal;
use crate::cli::Format;
use crate::flow::Flow;

/// One periodic report: aggregate counters plus the current flows and talkers.
#[derive(Serialize)]
struct Report<'a> {
    events_seen: u64,
    flow_count: usize,
    top_talkers: &'a [HostTotal],
    flows: &'a [Flow],
}

/// Render `flows`/`talkers` in the requested `format`.
pub fn render(format: Format, flows: &[Flow], talkers: &[HostTotal], events_seen: u64) {
    match format {
        Format::Table => render_table(flows, talkers, events_seen),
        Format::Json => render_json(flows, talkers, events_seen),
    }
}

fn render_table(flows: &[Flow], talkers: &[HostTotal], events_seen: u64) {
    println!(
        "---- active flows: {} ({events_seen} events streamed) ----",
        flows.len()
    );
    for f in flows {
        println!(
            "{:>21} -> {:<21} proto={:<3} {:>9} pkts {:>12} bytes  S{} F{} R{}",
            f.src.to_string(),
            f.dst.to_string(),
            f.protocol,
            f.packets,
            f.bytes,
            f.syn,
            f.fin,
            f.rst,
        );
    }
    println!("---- top talkers ----");
    for t in talkers {
        println!(
            "{:>15} {:>9} pkts {:>12} bytes",
            t.addr.to_string(),
            t.packets,
            t.bytes
        );
    }
}

fn render_json(flows: &[Flow], talkers: &[HostTotal], events_seen: u64) {
    let report = Report {
        events_seen,
        flow_count: flows.len(),
        top_talkers: talkers,
        flows,
    };
    match serde_json::to_string(&report) {
        Ok(json) => println!("{json}"),
        Err(e) => eprintln!("failed to serialise report: {e}"),
    }
}
