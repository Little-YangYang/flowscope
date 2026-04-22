#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::XdpContext,
};
use flowscope_common::{
    CaptureEvent, DnsEvent, FlowKey, FlowStats, PacketEvent, ProtoCounter, CAP_SNAPLEN,
    DNS_NAME_CAP, FAMILY_V4, FAMILY_V6, MAX_PROTOS, PROTO_ICMP, PROTO_OTHER, PROTO_TCP, PROTO_UDP,
    TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN,
};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

/// Per-protocol packet/byte counters (replaces the separate PACKETS/BYTES maps).
#[map]
static PROTO_STATS: PerCpuArray<ProtoCounter> = PerCpuArray::with_max_entries(MAX_PROTOS, 0);

/// Per-flow statistics keyed by the 5-tuple.
#[map]
static FLOWS: HashMap<FlowKey, FlowStats> = HashMap::with_max_entries(65536, 0);

/// Per-packet metadata stream consumed asynchronously by user space.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Parsed DNS query/response metadata.
#[map]
static DNS_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Raw packet captures (pcap source).
#[map]
static CAPTURE: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

/// Runtime configuration set by user space at startup:
///   [0] capture_enabled, [1] sample_modulo, [2] dns_enabled.
#[map]
static CONFIG: Array<u32> = Array::with_max_entries(4, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + mem::size_of::<T>() > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[inline(always)]
fn config(idx: u32) -> u32 {
    CONFIG.get(idx).copied().unwrap_or(0)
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
    let ether_type = unsafe { (*eth).ether_type };

    // Resolve L3 family, protocol and addresses for v4 / v6.
    let mut key = FlowKey::zeroed();
    let l4_off;
    let proto;
    match ether_type {
        EtherType::Ipv4 => {
            let ip: *const Ipv4Hdr = ptr_at(ctx, EthHdr::LEN)?;
            proto = unsafe { (*ip).proto };
            key.family = FAMILY_V4;
            let src = unsafe { (*ip).src_addr }.to_ne_bytes();
            let dst = unsafe { (*ip).dst_addr }.to_ne_bytes();
            key.src_addr[..4].copy_from_slice(&src);
            key.dst_addr[..4].copy_from_slice(&dst);
            l4_off = EthHdr::LEN + Ipv4Hdr::LEN;
        }
        EtherType::Ipv6 => {
            let ip: *const Ipv6Hdr = ptr_at(ctx, EthHdr::LEN)?;
            proto = unsafe { (*ip).next_hdr };
            key.family = FAMILY_V6;
            key.src_addr = unsafe { (*ip).src_addr.in6_u.u6_addr8 };
            key.dst_addr = unsafe { (*ip).dst_addr.in6_u.u6_addr8 };
            l4_off = EthHdr::LEN + Ipv6Hdr::LEN;
        }
        _ => return Ok(xdp_action::XDP_PASS),
    }
    key.protocol = proto as u8;

    let bucket = match proto {
        IpProto::Tcp => PROTO_TCP,
        IpProto::Udp => PROTO_UDP,
        IpProto::Icmp => PROTO_ICMP,
        _ => PROTO_OTHER,
    };

    let len = (ctx.data_end() - ctx.data()) as u64;
    if let Some(c) = PROTO_STATS.get_ptr_mut(bucket) {
        unsafe {
            (*c).packets += 1;
            (*c).bytes += len;
        }
    }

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
            // Port 53 either direction: surface the DNS query section.
            if config(2) != 0 && (u16::from_be(src_port) == 53 || u16::from_be(dst_port) == 53) {
                emit_dns(ctx, &key, l4_off, src_port);
            }
        }
        _ => {}
    }

    key.src_port = src_port;
    key.dst_port = dst_port;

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
            family: key.family,
            _pad: [0; 7],
        });
        entry.submit(0);
    }

    // Optional raw capture, gated by CONFIG and a simple modulo sampler.
    if config(0) != 0 {
        let modulo = config(1).max(1);
        if now % modulo as u64 == 0 {
            capture_frame(ctx, now);
        }
    }

    Ok(xdp_action::XDP_PASS)
}

/// Copy up to [`DNS_NAME_CAP`] bytes of the DNS query section into a ring event.
fn emit_dns(ctx: &XdpContext, key: &FlowKey, l4_off: usize, src_port: u16) {
    let dns_off = l4_off + UdpHdr::LEN;
    // DNS header: id(2) flags(2) qd(2) an(2) ns(2) ar(2) = 12 bytes.
    let hdr: *const [u8; 12] = match ptr_at(ctx, dns_off) {
        Ok(p) => p,
        Err(()) => return,
    };
    let hdr = unsafe { &*hdr };
    let txn_id = u16::from_be_bytes([hdr[0], hdr[1]]);
    let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
    let is_response = ((flags >> 15) & 1) as u8;

    let mut ev = match DNS_EVENTS.reserve::<DnsEvent>(0) {
        Some(e) => e,
        None => return,
    };
    // SAFETY: we fully initialise the struct below before submitting.
    let dst = ev.as_mut_ptr();
    unsafe {
        (*dst).timestamp_ns = bpf_ktime_get_ns();
        (*dst).src_addr = key.src_addr;
        (*dst).dst_addr = key.dst_addr;
        (*dst).txn_id = txn_id;
        (*dst).qtype = 0;
        (*dst).qclass = 0;
        (*dst).family = key.family;
        (*dst).is_response = is_response;
        (*dst)._pad = [0; 6];
        (*dst).qname = [0; DNS_NAME_CAP];
    }

    // Copy the raw question section verbatim; user space decodes the labels.
    let q_off = dns_off + 12;
    let data_end = ctx.data_end();
    let mut copied = 0usize;
    let mut i = 0usize;
    while i < DNS_NAME_CAP {
        let p = (ctx.data() + q_off + i) as *const u8;
        if (p as usize) + 1 > data_end {
            break;
        }
        unsafe {
            (*dst).qname[i & (DNS_NAME_CAP - 1)] = *p;
        }
        copied += 1;
        i += 1;
    }
    unsafe {
        (*dst).qname_len = copied as u16;
    }
    let _ = src_port;
    ev.submit(0);
}

/// Copy up to [`CAP_SNAPLEN`] bytes of the Ethernet frame into the capture ring.
///
/// Verifier note: the byte copy is the tricky part. `orig_len` comes from the
/// packet and is *not* an upper bound the verifier trusts, so we (a) clamp the
/// copy length to the destination buffer with `min`, (b) mask the destination
/// index with `CAP_SNAPLEN - 1` — `CAP_SNAPLEN` is a power of two, so the mask
/// proves `0 <= idx < CAP_SNAPLEN` statically — and (c) re-check `data + i`
/// against `data_end` inside the loop before every read so each access is
/// provably within the packet.
fn capture_frame(ctx: &XdpContext, now: u64) {
    let data = ctx.data();
    let data_end = ctx.data_end();
    let orig_len = data_end.saturating_sub(data);

    let mut ev = match CAPTURE.reserve::<CaptureEvent>(0) {
        Some(e) => e,
        None => return,
    };
    let dst = ev.as_mut_ptr();

    // Clamp the number of bytes we will copy to the fixed buffer size.
    let cap_len = if orig_len < CAP_SNAPLEN {
        orig_len
    } else {
        CAP_SNAPLEN
    };

    unsafe {
        (*dst).timestamp_ns = now;
        (*dst).orig_len = orig_len as u16;
        (*dst).cap_len = cap_len as u16;
        (*dst)._pad = [0; 4];
        (*dst).data = [0; CAP_SNAPLEN];
    }

    let mut i = 0usize;
    while i < cap_len {
        let p = (data + i) as *const u8;
        // Re-check the source pointer before each read so the verifier can
        // prove the access stays inside the packet bounds.
        if (p as usize) + 1 > data_end {
            break;
        }
        unsafe {
            (*dst).data[i & (CAP_SNAPLEN - 1)] = *p;
        }
        i += 1;
    }

    ev.submit(0);
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
