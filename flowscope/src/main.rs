use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use aya::{
    maps::{Array, HashMap as AyaHashMap, PerCpuArray, RingBuf},
    programs::{Xdp, XdpFlags},
};
use aya_log::EbpfLogger;
use flowscope_common::{
    CaptureEvent, DnsEvent, FlowKey, FlowStats, PacketEvent, ProtoCounter, MAX_PROTOS, PROTO_NAMES,
};
use tokio::io::unix::AsyncFd;
use tracing::{debug, info, warn};

use flowscope::analysis::top_talkers;
use flowscope::cli::Args;
use flowscope::config::Settings;
use flowscope::dns::decode_qname;
use flowscope::flow::{monotonic_ns, FlowTable};
use flowscope::metrics;
use flowscope::output::render;
use flowscope::pcap::PcapWriter;

/// Upper bound on ring-buffer items consumed per readable wakeup. Draining in
/// bounded batches keeps a packet flood from starving the periodic report tick.
const DRAIN_BATCH: usize = 512;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let settings = Settings::resolve(Args::parse_args())?;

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
        .attach(&settings.iface, XdpFlags::default())
        .context("failed to attach XDP (virtual ifaces may need XdpFlags::SKB_MODE)")?;

    info!(
        "attached XDP program to {}; press Ctrl-C to stop",
        settings.iface
    );

    // Push runtime switches down to the kernel program.
    let mut config: Array<_, u32> =
        Array::try_from(ebpf.take_map("CONFIG").context("CONFIG map missing")?)?;
    config.set(0, settings.pcap.is_some() as u32, 0)?;
    config.set(1, settings.sample.max(1), 0)?;
    config.set(2, settings.dns as u32, 0)?;

    let proto_stats: PerCpuArray<_, ProtoCounter> = PerCpuArray::try_from(
        ebpf.take_map("PROTO_STATS")
            .context("PROTO_STATS map missing")?,
    )?;
    let flow_map: AyaHashMap<_, FlowKey, FlowStats> =
        AyaHashMap::try_from(ebpf.take_map("FLOWS").context("FLOWS map missing")?)?;
    let mut flow_table = FlowTable::new(flow_map, Duration::from_secs(settings.idle_timeout));

    let events = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    let dns_events =
        RingBuf::try_from(ebpf.take_map("DNS_EVENTS").context("DNS_EVENTS map missing")?)?;
    let capture = RingBuf::try_from(ebpf.take_map("CAPTURE").context("CAPTURE map missing")?)?;
    let mut events_fd = AsyncFd::new(events)?;
    let mut dns_fd = AsyncFd::new(dns_events)?;
    let mut capture_fd = AsyncFd::new(capture)?;

    let mut pcap_writer = match &settings.pcap {
        Some(path) => Some(PcapWriter::create(path).context("failed to create pcap file")?),
        None => None,
    };

    // Optional Prometheus endpoint.
    let metrics_body = Arc::new(Mutex::new(String::new()));
    if let Some(addr) = settings.metrics_addr {
        let body = metrics_body.clone();
        tokio::spawn(async move {
            if let Err(e) = metrics::serve(addr, body).await {
                warn!("metrics server stopped: {e}");
            }
        });
        info!("serving Prometheus metrics on {addr}");
    }

    let start_ns = monotonic_ns();
    let mut events_seen: u64 = 0;
    let mut dns_seen: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_secs(settings.interval));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let uptime = Duration::from_nanos(monotonic_ns().saturating_sub(start_ns));
                let flows = flow_table.snapshot()?;
                info!(
                    "shutting down: {} flows, {} packet events, {} dns queries, uptime {:?}",
                    flows.len(),
                    events_seen,
                    dns_seen,
                    uptime,
                );
                break;
            }
            _ = tick.tick() => {
                let now = monotonic_ns();
                let evicted = flow_table.evict_idle(now)?;
                if evicted > 0 {
                    debug!("evicted {evicted} idle flows");
                }
                let flows = flow_table.snapshot()?;
                let talkers = top_talkers(&flows, settings.top);
                render(settings.format, &flows, &talkers, events_seen);
                let body = build_prometheus_body(
                    &proto_stats,
                    flows.len() as u64,
                    events_seen,
                    dns_seen,
                );
                if let Ok(mut slot) = metrics_body.lock() {
                    *slot = body;
                }
            }
            guard = events_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                let mut drained = 0usize;
                while drained < DRAIN_BATCH {
                    let Some(item) = ring.next() else { break };
                    let ev: PacketEvent = read_event(&item);
                    events_seen += 1;
                    drained += 1;
                    debug!(
                        "pkt {}B proto={} flags={:#04x} family={}",
                        ev.len, ev.protocol, ev.tcp_flags, ev.family
                    );
                }
                if drained == DRAIN_BATCH {
                    debug!("EVENTS drain hit batch cap ({DRAIN_BATCH})");
                }
                guard.clear_ready();
            }
            guard = dns_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                let mut drained = 0usize;
                while drained < DRAIN_BATCH {
                    let Some(item) = ring.next() else { break };
                    let ev: DnsEvent = read_event(&item);
                    dns_seen += 1;
                    drained += 1;
                    let name = decode_qname(&ev.qname, ev.qname_len as usize);
                    debug!(
                        "dns txn={:#06x} {} qtype={} response={}",
                        ev.txn_id, name, ev.qtype, ev.is_response
                    );
                }
                if drained == DRAIN_BATCH {
                    debug!("DNS_EVENTS drain hit batch cap ({DRAIN_BATCH})");
                }
                guard.clear_ready();
            }
            guard = capture_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                let mut drained = 0usize;
                while drained < DRAIN_BATCH {
                    let Some(item) = ring.next() else { break };
                    let ev: CaptureEvent = read_event(&item);
                    drained += 1;
                    if let Some(writer) = pcap_writer.as_mut() {
                        let cap = ev.cap_len as usize;
                        if let Err(e) = writer.write(ev.timestamp_ns, ev.orig_len, &ev.data[..cap]) {
                            warn!("pcap write failed: {e}");
                        }
                    }
                }
                if drained == DRAIN_BATCH {
                    debug!("CAPTURE drain hit batch cap ({DRAIN_BATCH})");
                }
                guard.clear_ready();
            }
        }
    }

    Ok(())
}

/// Copy a ring-buffer record out of the (possibly unaligned) mapped slice.
fn read_event<T: Copy>(item: &[u8]) -> T {
    debug_assert!(item.len() >= core::mem::size_of::<T>());
    unsafe { core::ptr::read_unaligned(item.as_ptr() as *const T) }
}

/// Render the current counters into a Prometheus exposition body. Per-CPU
/// protocol slots are summed across CPUs before being emitted.
fn build_prometheus_body(
    proto_stats: &PerCpuArray<aya::maps::MapData, ProtoCounter>,
    flows: u64,
    packet_events: u64,
    dns_queries: u64,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "# HELP flowscope_packets_total Packets seen per protocol.");
    let _ = writeln!(out, "# TYPE flowscope_packets_total counter");
    let _ = writeln!(out, "# HELP flowscope_bytes_total Bytes seen per protocol.");
    let _ = writeln!(out, "# TYPE flowscope_bytes_total counter");
    for (i, name) in PROTO_NAMES.iter().enumerate() {
        let (mut packets, mut bytes) = (0u64, 0u64);
        if let Ok(values) = proto_stats.get(&(i as u32), 0) {
            for v in values.iter() {
                packets += v.packets;
                bytes += v.bytes;
            }
        }
        let _ = writeln!(out, "flowscope_packets_total{{proto=\"{name}\"}} {packets}");
        let _ = writeln!(out, "flowscope_bytes_total{{proto=\"{name}\"}} {bytes}");
    }
    let _ = writeln!(out, "# HELP flowscope_flows Live flows in the table.");
    let _ = writeln!(out, "# TYPE flowscope_flows gauge");
    let _ = writeln!(out, "flowscope_flows {flows}");
    let _ = writeln!(out, "# HELP flowscope_packet_events_total Packet events streamed.");
    let _ = writeln!(out, "# TYPE flowscope_packet_events_total counter");
    let _ = writeln!(out, "flowscope_packet_events_total {packet_events}");
    let _ = writeln!(out, "# HELP flowscope_dns_queries_total DNS queries observed.");
    let _ = writeln!(out, "# TYPE flowscope_dns_queries_total counter");
    let _ = writeln!(out, "flowscope_dns_queries_total {dns_queries}");
    out
}

// Keep MAX_PROTOS referenced so a future protocol-count change is a compile
// error here rather than a silent metrics mismatch.
const _: () = assert!(MAX_PROTOS == 4);
