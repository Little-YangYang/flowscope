#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::XdpContext,
};
use flowscope_common::{
    FlowKey, FlowStats, PacketEvent, MAX_PROTOS, PROTO_ICMP, PROTO_OTHER, PROTO_TCP, PROTO_UDP,
    TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN,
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

/// Per-packet metadata stream consumed asynchronously by user space.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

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
    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut tcp_flags = 0u8;
    match proto {
        IpProto::Tcp => {
            let tcp: *const TcpHdr = ptr_at(ctx, l4_off)?;
            unsafe {
                src_port = (*tcp).source;
                dst_port = (*tcp).dest;
                if (*tcp).fin() != 0 {
                    tcp_flags |= TCP_FIN;
                }
                if (*tcp).syn() != 0 {
                    tcp_flags |= TCP_SYN;
                }
                if (*tcp).rst() != 0 {
                    tcp_flags |= TCP_RST;
                }
                if (*tcp).psh() != 0 {
                    tcp_flags |= TCP_PSH;
                }
                if (*tcp).ack() != 0 {
                    tcp_flags |= TCP_ACK;
                }
            }
        }
        IpProto::Udp => {
            let udp: *const UdpHdr = ptr_at(ctx, l4_off)?;
            unsafe {
                src_port = (*udp).source;
                dst_port = (*udp).dest;
            }
        }
        _ => {}
    }

    let key = FlowKey {
        src_addr: unsafe { (*ip).src_addr },
        dst_addr: unsafe { (*ip).dst_addr },
        src_port,
        dst_port,
        protocol: proto as u8,
        _pad: [0; 3],
    };

    let now = unsafe { bpf_ktime_get_ns() };
    let syn = (tcp_flags & TCP_SYN != 0) as u32;
    let fin = (tcp_flags & TCP_FIN != 0) as u32;
    let rst = (tcp_flags & TCP_RST != 0) as u32;
    if let Some(stats) = unsafe { FLOWS.get_ptr_mut(&key) } {
        unsafe {
            (*stats).packets += 1;
            (*stats).bytes += len;
            (*stats).last_seen_ns = now;
            (*stats).syn += syn;
            (*stats).fin += fin;
            (*stats).rst += rst;
        }
    } else {
        let mut stats = FlowStats::new(len, now);
        stats.syn = syn;
        stats.fin = fin;
        stats.rst = rst;
        let _ = FLOWS.insert(&key, &stats, 0);
    }

    if let Some(mut entry) = EVENTS.reserve::<PacketEvent>(0) {
        entry.write(PacketEvent {
            timestamp_ns: now,
            src_addr: key.src_addr,
            dst_addr: key.dst_addr,
            src_port,
            dst_port,
            len: len as u16,
            protocol: key.protocol,
            tcp_flags,
        });
        entry.submit(0);
    }

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
