use std::sync::Arc;

use anyhow::{Context, Result};
use aya::maps::{Array, HashMap as AyaHashMap, PerCpuArray, RingBuf};
use aya::programs::{Xdp, XdpFlags};
use aya_log::EbpfLogger;
use clap::Parser;
use flowscope_common::{
    CaptureEvent, DnsEvent, FlowKey, FlowStats, PacketEvent, ProtoCounter, CAP_SNAPLEN, MAX_PROTOS,
    PROTO_NAMES,
};
use tokio::io::unix::AsyncFd;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

mod analysis;
mod cli;
mod config;
mod dns;
mod flow;
mod metrics;
mod output;
mod pcap;

use cli::Args;
use config::{Config, Settings};
use flow::{monotonic_ns, FlowTable};
use metrics::{MetricsBody, MetricsSnapshot};
use pcap::PcapWriter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let config = match &args.config {
        Some(path) => Some(Config::from_path(path)?),
        None => None,
    };
    let settings = Settings::resolve(&args, config);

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

    // Push runtime config into the kernel: capture_enabled, sample_modulo,
    // dns_enabled. DNS summaries are always on; capture follows --pcap.
    let mut cfg: Array<_, u32> =
        Array::try_from(ebpf.take_map("CONFIG").context("CONFIG map missing")?)?;
    let capture_enabled = settings.pcap.is_some() as u32;
    cfg.set(0, capture_enabled, 0)?;
    cfg.set(1, settings.sample.max(1) as u32, 0)?;
    cfg.set(2, 1u32, 0)?;

    let proto_stats: PerCpuArray<_, ProtoCounter> =
        PerCpuArray::try_from(ebpf.take_map("PROTO_STATS").context("PROTO_STATS map missing")?)?;

    let flow_map: AyaHashMap<_, FlowKey, FlowStats> =
        AyaHashMap::try_from(ebpf.take_map("FLOWS").context("FLOWS map missing")?)?;
    let mut flows = FlowTable::new(flow_map, settings.idle_timeout);

    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    let mut async_fd = AsyncFd::new(ring)?;

    let dns_ring =
        RingBuf::try_from(ebpf.take_map("DNS_EVENTS").context("DNS_EVENTS map missing")?)?;
    let mut dns_fd = AsyncFd::new(dns_ring)?;

    let capture_ring =
        RingBuf::try_from(ebpf.take_map("CAPTURE").context("CAPTURE map missing")?)?;
    let mut capture_fd = AsyncFd::new(capture_ring)?;

    let mut pcap_writer = match &settings.pcap {
        Some(path) => {
            let writer = PcapWriter::create(path, CAP_SNAPLEN as u32)
                .with_context(|| format!("failed to create pcap file {}", path.display()))?;
            info!("writing sampled frames to {}", path.display());
            Some(writer)
        }
        None => None,
    };

    let metrics_body: MetricsBody = Arc::new(Mutex::new(String::new()));
    if let Some(addr) = settings.metrics_addr.clone() {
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
    let mut tick = tokio::time::interval(settings.interval);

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
                let talkers = analysis::top_talkers(&snapshot, settings.top);
                output::render(settings.format, &snapshot, &talkers, events_seen);

                let (packets, bytes) = sum_proto_stats(&proto_stats);
                let metrics_snapshot = MetricsSnapshot {
                    packets,
                    bytes,
                    flows: snapshot.len() as u64,
                    packet_events: events_seen,
                    dns_queries: dns_seen,
                };
                let rendered = metrics::render_prometheus(&metrics_snapshot);
                *metrics_body.lock().await = rendered;

                if let Some(w) = pcap_writer.as_mut() {
                    let _ = w.flush();
                }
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
            guard = capture_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { core_read::<CaptureEvent>(&item) };
                    if let Some(w) = pcap_writer.as_mut() {
                        let cap = (ev.cap_len as usize).min(CAP_SNAPLEN);
                        if let Err(e) = w.write(ev.timestamp_ns, ev.orig_len as u32, &ev.data[..cap]) {
                            warn!("pcap write failed: {e}");
                        }
                    }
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

/// Sum the combined per-CPU [`ProtoCounter`] map into per-protocol packet and
/// byte arrays.
fn sum_proto_stats(
    map: &PerCpuArray<aya::maps::MapData, ProtoCounter>,
) -> ([u64; PROTO_NAMES.len()], [u64; PROTO_NAMES.len()]) {
    let mut packets = [0u64; PROTO_NAMES.len()];
    let mut bytes = [0u64; PROTO_NAMES.len()];
    for i in 0..(MAX_PROTOS as usize).min(PROTO_NAMES.len()) {
        if let Ok(values) = map.get(&(i as u32), 0) {
            for c in values.iter() {
                packets[i] += c.packets;
                bytes[i] += c.bytes;
            }
        }
    }
    (packets, bytes)
}
