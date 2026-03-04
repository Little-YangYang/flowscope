use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use aya::maps::{HashMap as AyaHashMap, PerCpuArray, RingBuf};
use aya::programs::{Xdp, XdpFlags};
use aya_log::EbpfLogger;
use clap::Parser;
use flowscope_common::{
    DnsEvent, FlowKey, FlowStats, PacketEvent, MAX_PROTOS, PROTO_NAMES,
};
use tokio::io::unix::AsyncFd;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

mod analysis;
mod cli;
mod dns;
mod flow;
mod metrics;
mod output;

use cli::{Args, Format};
use flow::{monotonic_ns, FlowTable};
use metrics::{MetricsSnapshot, MetricsBody};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let iface = args
        .iface
        .clone()
        .unwrap_or_else(|| flowscope_common::DEFAULT_IFACE.to_string());
    let top = args.top.unwrap_or(10);
    let format = args.format.unwrap_or(Format::Table);
    let idle_timeout = Duration::from_secs(args.idle_timeout.unwrap_or(300));

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/flowscope"
    )))
    .context("failed to load eBPF object")?;

    if let Err(e) = EbpfLogger::init(&mut ebpf) {
        warn!("failed to initialise eBPF logger: {e}");
    }

    let program: &mut Xdp = ebpf
        .program_mut("flowscope")
        .context("`flowscope` program not found")?
        .try_into()?;
    program.load()?;
    program
        .attach(&iface, XdpFlags::default())
        .context("failed to attach XDP (virtual ifaces may need XdpFlags::SKB_MODE)")?;

    info!("attached XDP program to {iface}; press Ctrl-C to stop");

    let packets: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.take_map("PACKETS").context("PACKETS map missing")?)?;
    let bytes: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.take_map("BYTES").context("BYTES map missing")?)?;

    let flow_map: AyaHashMap<_, FlowKey, FlowStats> =
        AyaHashMap::try_from(ebpf.take_map("FLOWS").context("FLOWS map missing")?)?;
    let mut flows = FlowTable::new(flow_map, idle_timeout);

    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    let mut async_fd = AsyncFd::new(ring)?;

    let dns_ring = RingBuf::try_from(ebpf.take_map("DNS_EVENTS").context("DNS_EVENTS map missing")?)?;
    let mut dns_fd = AsyncFd::new(dns_ring)?;

    // Optional Prometheus exporter, sharing a body the main loop refreshes.
    let metrics_body: MetricsBody = Arc::new(Mutex::new(String::new()));
    if let Some(addr) = args.metrics_addr.clone() {
        info!("serving Prometheus metrics on http://{addr}/metrics");
        let body = Arc::clone(&metrics_body);
        tokio::spawn(async move {
            if let Err(e) = metrics::serve(addr, body).await {
                warn!("metrics server stopped: {e}");
            }
        });
    }

    let mut events_seen: u64 = 0;
    let mut dns_seen: u64 = 0;
    let mut tick = tokio::time::interval(args.interval_duration());

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let now = monotonic_ns();
                if let Ok(removed) = flows.evict_idle(now) {
                    if removed > 0 {
                        debug!("evicted {removed} idle flows");
                    }
                }
                let snapshot = flows.snapshot()?;
                let talkers = analysis::top_talkers(&snapshot, top);
                output::render(format, &snapshot, &talkers, events_seen);

                let metrics_snapshot = MetricsSnapshot {
                    packets: sum_per_proto(&packets),
                    bytes: sum_per_proto(&bytes),
                    flows: snapshot.len() as u64,
                    packet_events: events_seen,
                    dns_queries: dns_seen,
                };
                let rendered = metrics::render_prometheus(&metrics_snapshot);
                *metrics_body.lock().await = rendered;
            }
            guard = async_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { core_read::<PacketEvent>(&item) };
                    events_seen += 1;
                    debug!(
                        "pkt proto={} {}B flags={:#04x} fam={}",
                        ev.protocol, ev.len, ev.tcp_flags, ev.family
                    );
                }
                guard.clear_ready();
            }
            guard = dns_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { core_read::<DnsEvent>(&item) };
                    dns_seen += 1;
                    let name = dns::decode_qname(&ev.qname, ev.qname_len as usize);
                    debug!(
                        "dns {} txn={:#06x} qtype={} resp={} {}",
                        name, ev.txn_id, ev.qtype, ev.is_response, ev.family
                    );
                }
                guard.clear_ready();
            }
        }
    }
}

/// Read a `Copy` event out of a ring-buffer slice without alignment
/// assumptions.
unsafe fn core_read<T: Copy>(item: &[u8]) -> T {
    std::ptr::read_unaligned(item.as_ptr() as *const T)
}

/// Sum a per-CPU `u64` array map across all CPUs into a per-protocol array.
fn sum_per_proto(
    map: &PerCpuArray<aya::maps::MapData, u64>,
) -> [u64; PROTO_NAMES.len()] {
    let mut totals = [0u64; PROTO_NAMES.len()];
    for (i, total) in totals.iter_mut().enumerate().take(MAX_PROTOS as usize) {
        if let Ok(values) = map.get(&(i as u32), 0) {
            *total = values.iter().copied().sum();
        }
    }
    totals
}
