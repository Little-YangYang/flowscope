#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::PerCpuArray,
    programs::XdpContext,
};
use flowscope_common::{MAX_PROTOS, PROTO_ICMP, PROTO_OTHER, PROTO_TCP, PROTO_UDP};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
};

/// Per-protocol packet counts, indexed by the PROTO_* constants.
#[map]
static PACKETS: PerCpuArray<u64> = PerCpuArray::with_max_entries(MAX_PROTOS, 0);

/// Per-protocol byte counts, indexed by the PROTO_* constants.
#[map]
static BYTES: PerCpuArray<u64> = PerCpuArray::with_max_entries(MAX_PROTOS, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + mem::size_of::<T>() > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[xdp]
pub fn flowscope(ctx: XdpContext) -> u32 {
    match try_flowscope(&ctx) {
        Ok(action) => action,
        Err(()) => xdp_action::XDP_PASS,
    }
}

fn try_flowscope(ctx: &XdpContext) -> Result<u32, ()> {
    let eth: *const EthHdr = ptr_at(ctx, 0)?;
    if unsafe { (*eth).ether_type } != EtherType::Ipv4 {
        return Ok(xdp_action::XDP_PASS);
    }

    let ip: *const Ipv4Hdr = ptr_at(ctx, EthHdr::LEN)?;
    let bucket = match unsafe { (*ip).proto } {
        IpProto::Tcp => PROTO_TCP,
        IpProto::Udp => PROTO_UDP,
        IpProto::Icmp => PROTO_ICMP,
        _ => PROTO_OTHER,
    };

    let len = (ctx.data_end() - ctx.data()) as u64;
    if let Some(p) = PACKETS.get_ptr_mut(bucket) {
        unsafe { *p += 1 };
    }
    if let Some(b) = BYTES.get_ptr_mut(bucket) {
        unsafe { *b += len };
    }

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
