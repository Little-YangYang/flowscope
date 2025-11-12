#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{HashMap, PerCpuArray},
    programs::XdpContext,
};
use flowscope_common::{
    FlowKey, FlowStats, MAX_PROTOS, PROTO_ICMP, PROTO_OTHER, PROTO_TCP, PROTO_UDP,
};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

#[map]
static PACKETS: PerCpuArray<u64> = PerCpuArray::with_max_entries(MAX_PROTOS, 0);

#[map]
static BYTES: PerCpuArray<u64> = PerCpuArray::with_max_entries(MAX_PROTOS, 0);

/// Per-flow statistics keyed by the 5-tuple.
#[map]
static FLOWS: HashMap<FlowKey, FlowStats> = HashMap::with_max_entries(65536, 0);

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
    let proto = unsafe { (*ip).proto };
    let bucket = match proto {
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

    // IPv4 options are not parsed; assume a 20-byte header.
    let l4_off = EthHdr::LEN + Ipv4Hdr::LEN;
    let (src_port, dst_port) = match proto {
        IpProto::Tcp => {
            let tcp: *const TcpHdr = ptr_at(ctx, l4_off)?;
            unsafe { ((*tcp).source, (*tcp).dest) }
        }
        IpProto::Udp => {
            let udp: *const UdpHdr = ptr_at(ctx, l4_off)?;
            unsafe { ((*udp).source, (*udp).dest) }
        }
        _ => (0, 0),
    };

    let key = FlowKey {
        src_addr: unsafe { (*ip).src_addr },
        dst_addr: unsafe { (*ip).dst_addr },
        src_port,
        dst_port,
        protocol: proto as u8,
        _pad: [0; 3],
    };

    let now = unsafe { bpf_ktime_get_ns() };
    if let Some(stats) = unsafe { FLOWS.get_ptr_mut(&key) } {
        unsafe {
            (*stats).packets += 1;
            (*stats).bytes += len;
            (*stats).last_seen_ns = now;
        }
    } else {
        let stats = FlowStats::new(len, now);
        let _ = FLOWS.insert(&key, &stats, 0);
    }

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
