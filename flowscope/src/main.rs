mod analysis;
mod cli;
mod dns;
mod flow;
mod output;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::time::Duration;

use anyhow::{Context, Result};
use aya::{
    maps::{HashMap as AyaHashMap, RingBuf},
    programs::{Xdp, XdpFlags},
};
use aya_log::EbpfLogger;
use clap::Parser;
use flowscope_common::{DnsEvent, FlowKey, FlowStats, PacketEvent, FAMILY_V4};
use tokio::io::unix::AsyncFd;
use tracing::{debug, info, warn};

use crate::cli::Args;
use crate::flow::{monotonic_ns, FlowTable};

/// Render a 16-byte address slot as a printable [`IpAddr`] given its family.
fn fmt_addr(addr: &[u8; 16], family: u8) -> IpAddr {
    if family == FAMILY_V4 {
        IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))
    } else {
        IpAddr::V6(Ipv6Addr::from(*addr))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();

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
        .attach(&args.iface, XdpFlags::default())
        .context("failed to attach XDP (virtual ifaces may need XdpFlags::SKB_MODE)")?;

    info!("attached XDP program to {}; press Ctrl-C to stop", args.iface);

    let flows: AyaHashMap<_, FlowKey, FlowStats> =
        AyaHashMap::try_from(ebpf.take_map("FLOWS").context("FLOWS map missing")?)?;
    let mut table = FlowTable::new(flows, Duration::from_secs(args.idle_timeout));
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    let mut async_fd = AsyncFd::new(ring)?;
    let dns_ring = RingBuf::try_from(ebpf.take_map("DNS_EVENTS").context("DNS_EVENTS map missing")?)?;
    let mut dns_fd = AsyncFd::new(dns_ring)?;

    let mut events_seen: u64 = 0;
    let mut dns_queries: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_secs(args.interval));

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let evicted = table.evict_idle(monotonic_ns())?;
                if evicted > 0 {
                    debug!("evicted {evicted} idle flow(s); {dns_queries} dns queries seen");
                }
                let snapshot = table.snapshot()?;
                let talkers = analysis::top_talkers(&snapshot, args.top);
                output::render(args.format, &snapshot, &talkers, events_seen);
            }
            guard = async_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { ptr::read_unaligned(item.as_ptr() as *const PacketEvent) };
                    events_seen += 1;
                    debug!(
                        "pkt {}:{} -> {}:{} {}B proto={} flags={:#04x}",
                        fmt_addr(&ev.src_addr, ev.family),
                        u16::from_be(ev.src_port),
                        fmt_addr(&ev.dst_addr, ev.family),
                        u16::from_be(ev.dst_port),
                        ev.len,
                        ev.protocol,
                        ev.tcp_flags,
                    );
                }
                guard.clear_ready();
            }
            guard = dns_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { ptr::read_unaligned(item.as_ptr() as *const DnsEvent) };
                    dns_queries += 1;
                    let name = dns::decode_qname(&ev.qname, ev.qname_len as usize);
                    if ev.is_response == 0 {
                        info!("dns query {name} type={}", ev.qtype);
                    } else {
                        debug!("dns response {name} type={} txn={:#06x}", ev.qtype, ev.txn_id);
                    }
                }
                guard.clear_ready();
            }
        }
    }
}
