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

    let flows: AyaHashMap<_, FlowKey, FlowStats> =
        AyaHashMap::try_from(ebpf.take_map("FLOWS").context("FLOWS map missing")?)?;
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    let mut async_fd = AsyncFd::new(ring)?;

    let mut events_seen: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            _ = tick.tick() => dump_flows(&flows, events_seen)?,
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

fn dump_flows(
    flows: &AyaHashMap<aya::maps::MapData, FlowKey, FlowStats>,
    events_seen: u64,
) -> Result<()> {
    info!("---- active flows ({events_seen} packet events streamed) ----");
    for entry in flows.iter() {
        let (key, stats) = entry?;
        let src = format!(
            "{}:{}",
            Ipv4Addr::from(u32::from_be(key.src_addr)),
            u16::from_be(key.src_port)
        );
        let dst = format!(
            "{}:{}",
            Ipv4Addr::from(u32::from_be(key.dst_addr)),
            u16::from_be(key.dst_port)
        );
        info!(
            "{src:>21} -> {dst:<21} proto={:<3} {:>9} pkts {:>12} bytes  S{} F{} R{}",
            key.protocol, stats.packets, stats.bytes, stats.syn, stats.fin, stats.rst
        );
    }
    Ok(())
}
