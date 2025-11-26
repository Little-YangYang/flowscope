use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, Result};
use aya::{
    maps::HashMap as AyaHashMap,
    programs::{Xdp, XdpFlags},
};
use aya_log::EbpfLogger;
use flowscope_common::{FlowKey, FlowStats};
use log::{info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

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

    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        info!("---- active flows ----");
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
    }
}
