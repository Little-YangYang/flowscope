use std::net::IpAddr;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use aya::{
    maps::{Array, HashMap as AyaHashMap, RingBuf},
    programs::{Xdp, XdpFlags},
};
use aya_log::EbpfLogger;
use clap::Parser;
use flowscope::cli::Args;
use flowscope::config::Settings;
use flowscope::flow::{monotonic_ns, FlowTable};
use flowscope::pcap::PcapWriter;
use flowscope::{analysis, dns, metrics, output};
use flowscope_common::{
    CaptureEvent, DnsEvent, PacketEvent, DNS_NAME_CAP, FAMILY_V4, PROTO_NAMES,
};
use tokio::io::unix::AsyncFd;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let settings = Settings::resolve(args)?;

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/flowscope"
    )))
    .context("failed to load eBPF object")?;

    if let Err(e) = EbpfLogger::init(&mut ebpf) {
        warn!("failed to initialise eBPF logger: {e}");
    }

    // Push runtime configuration into the CONFIG array the eBPF program reads.
    {
        let mut config: Array<_, u32> =
            Array::try_from(ebpf.map_mut("CONFIG").context("CONFIG map missing")?)?;
        config.set(0, settings.capture_enabled as u32, 0)?;
        config.set(1, settings.sample_modulo, 0)?;
        config.set(2, settings.dns_enabled as u32, 0)?;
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

    let mut flow_table = FlowTable::new(
        AyaHashMap::try_from(ebpf.take_map("FLOWS").context("FLOWS map missing")?)?,
        settings.idle_timeout,
    );
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    let mut events_fd = AsyncFd::new(ring)?;
    let dns_ring = RingBuf::try_from(ebpf.take_map("DNS_EVENTS").context("DNS_EVENTS missing")?)?;
    let mut dns_fd = AsyncFd::new(dns_ring)?;
    let capture_ring =
        RingBuf::try_from(ebpf.take_map("CAPTURE").context("CAPTURE map missing")?)?;
    let mut capture_fd = AsyncFd::new(capture_ring)?;

    let mut pcap = match &settings.pcap_path {
        Some(path) => Some(PcapWriter::create(path)?),
        None => None,
    };

    // Shared Prometheus body, refreshed each tick and served by the metrics task.
    let metrics_body = Arc::new(Mutex::new(String::new()));
    if let Some(addr) = settings.metrics_addr {
        let body = metrics_body.clone();
        tokio::spawn(async move {
            if let Err(e) = metrics::serve(addr, body).await {
                warn!("metrics server stopped: {e}");
            }
        });
    }

    let mut events_seen: u64 = 0;
    let mut dns_queries: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let flows = flow_table.snapshot()?;
                let talkers = analysis::top_talkers(&flows, settings.top_n);
                output::render(settings.format, &flows, &talkers, events_seen);
                let evicted = flow_table.evict_idle(monotonic_ns())?;
                if evicted > 0 {
                    debug!("evicted {evicted} idle flows");
                }
                let mut body = metrics_body.lock().await;
                *body = metrics::render_prometheus(&flows, events_seen, dns_queries);
            }
            guard = events_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { ptr::read_unaligned(item.as_ptr() as *const PacketEvent) };
                    events_seen += 1;
                    log_packet(&ev);
                }
                guard.clear_ready();
            }
            guard = dns_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { ptr::read_unaligned(item.as_ptr() as *const DnsEvent) };
                    dns_queries += 1;
                    let qname_len = (ev.qname_len as usize).min(DNS_NAME_CAP);
                    let name = dns::decode_qname(&ev.qname, qname_len);
                    debug!(
                        "dns {} {} {} txn={:#06x}",
                        if ev.is_response != 0 { "resp" } else { "query" },
                        dns::qtype_name(ev.qtype),
                        name,
                        ev.txn_id
                    );
                }
                guard.clear_ready();
            }
            guard = capture_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { ptr::read_unaligned(item.as_ptr() as *const CaptureEvent) };
                    if let Some(writer) = pcap.as_mut() {
                        let cap = (ev.cap_len as usize).min(ev.data.len());
                        writer.write(ev.timestamp_ns, ev.orig_len as u32, &ev.data[..cap])?;
                    }
                }
                guard.clear_ready();
            }
        }
    }
}

fn log_packet(ev: &PacketEvent) {
    let (src, dst) = if ev.family == FAMILY_V4 {
        (
            IpAddr::from([ev.src_addr[0], ev.src_addr[1], ev.src_addr[2], ev.src_addr[3]]),
            IpAddr::from([ev.dst_addr[0], ev.dst_addr[1], ev.dst_addr[2], ev.dst_addr[3]]),
        )
    } else {
        (IpAddr::from(ev.src_addr), IpAddr::from(ev.dst_addr))
    };
    let proto = PROTO_NAMES.get(ev.protocol as usize).copied().unwrap_or("?");
    debug!(
        "pkt {}:{} -> {}:{} {}B proto={} flags={:#04x}",
        src,
        u16::from_be(ev.src_port),
        dst,
        u16::from_be(ev.dst_port),
        ev.len,
        proto,
        ev.tcp_flags,
    );
}
