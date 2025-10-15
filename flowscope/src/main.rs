use std::time::Duration;

use anyhow::{Context, Result};
use aya::{
    maps::PerCpuArray,
    programs::{Xdp, XdpFlags},
};
use aya_log::EbpfLogger;
use log::{info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

    let iface = std::env::args()
        .nth(1)
        .unwrap_or_else(|| flowscope_common::DEFAULT_IFACE.to_string());

    // The eBPF object is compiled by build.rs (via aya-build) into OUT_DIR.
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
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let total: u64 = packets.get(&0, 0)?.iter().sum();
        info!("packets seen: {total}");
    }
}
