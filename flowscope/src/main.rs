use std::net::Ipv4Addr;
use std::ptr;
use std::time::Duration;

use anyhow::{Context, Result};
use aya::{
    maps::{HashMap as AyaHashMap, RingBuf},
    programs::{Xdp, XdpFlags},
};
use aya_log::EbpfLogger;
use flowscope_common::{FlowKey, FlowStats, PacketEvent};
use tokio::io::unix::AsyncFd;
use tracing::{debug, info, warn};

mod analysis;
mod flow;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let iface = std::env::args()
        .nth(1)
        .unwrap_or_else(|| flowscope_common::DEFAULT_IFACE.to_string());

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

    let flows_map: AyaHashMap<_, FlowKey, FlowStats> =
        AyaHashMap::try_from(ebpf.take_map("FLOWS").context("FLOWS map missing")?)?;
    let mut flow_table = flow::FlowTable::new(flows_map, Duration::from_secs(60));
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    let mut async_fd = AsyncFd::new(ring)?;

    let mut events_seen: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let evicted = flow_table.evict_idle(flow::monotonic_ns())?;
                let flows = flow_table.snapshot()?;
                info!(
                    "---- active flows: {} ({events_seen} events streamed, {evicted} evicted) ----",
                    flows.len()
                );
                for f in &flows {
                    info!(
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
                info!("---- top talkers ----");
                for t in analysis::top_talkers(&flows, 10) {
                    info!("{:>15} {:>9} pkts {:>12} bytes", t.addr.to_string(), t.packets, t.bytes);
                }
            }
            guard = async_fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev = unsafe { ptr::read_unaligned(item.as_ptr() as *const PacketEvent) };
                    events_seen += 1;
                    debug!(
                        "pkt {}:{} -> {}:{} {}B proto={} flags={:#04x}",
                        Ipv4Addr::from(u32::from_be(ev.src_addr)),
                        u16::from_be(ev.src_port),
                        Ipv4Addr::from(u32::from_be(ev.dst_addr)),
                        u16::from_be(ev.dst_port),
                        ev.len,
                        ev.protocol,
                        ev.tcp_flags,
                    );
                }
                guard.clear_ready();
            }
        }
    }
}
