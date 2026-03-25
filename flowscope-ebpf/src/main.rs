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

/// Combined per-protocol packet/byte counters; one lookup updates both.
#[map]
static PROTO_STATS: PerCpuArray<ProtoCounter> = PerCpuArray::with_max_entries(MAX_PROTOS, 0);

/// Per-flow statistics keyed by the 5-tuple.
#[map]
static FLOWS: HashMap<FlowKey, FlowStats> = HashMap::with_max_entries(65536, 0);

/// Per-packet metadata stream consumed asynchronously by user space.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// DNS question/answer summaries.
#[map]
static DNS_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Sampled raw frames mirrored for pcap export.
#[map]
static CAPTURE: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

/// Runtime configuration written by user space at startup:
/// index 0 = capture_enabled, 1 = sample_modulo, 2 = dns_enabled.
#[map]
static CONFIG: Array<u32> = Array::with_max_entries(4, 0);

/// Per-CPU running packet index, used to drive deterministic sampling.
#[map]
static PKT_INDEX: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + mem::size_of::<T>() > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

/// Copy 16 contiguous bytes from the packet at `offset` (e.g. an IPv6 address)
/// with an explicit `data_end` bound so the verifier is satisfied.
#[inline(always)]
fn read_addr16(ctx: &XdpContext, offset: usize) -> Result<[u8; 16], ()> {
    let mut out = [0u8; 16];
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + 16 > end {
        return Err(());
    }
    let base = (start + offset) as *const u8;
    for (i, b) in out.iter_mut().enumerate() {
        *b = unsafe { *base.add(i) };
    }
    Ok(out)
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

    let mut src_addr = [0u8; 16];
    let mut dst_addr = [0u8; 16];
    let family;
    let proto;
    let l4_off;

    match ether_type {
        EtherType::Ipv4 => {
            let ip: *const Ipv4Hdr = ptr_at(ctx, EthHdr::LEN)?;
            proto = unsafe { (*ip).proto };
            src_addr[..4].copy_from_slice(&unsafe { (*ip).src_addr }.to_ne_bytes());
            dst_addr[..4].copy_from_slice(&unsafe { (*ip).dst_addr }.to_ne_bytes());
            family = FAMILY_V4;
            l4_off = EthHdr::LEN + Ipv4Hdr::LEN;
        }
        EtherType::Ipv6 => {
            let ip: *const Ipv6Hdr = ptr_at(ctx, EthHdr::LEN)?;
            proto = unsafe { (*ip).next_hdr };
            // src_addr sits 8 bytes into the fixed IPv6 header, dst_addr 24.
            src_addr = read_addr16(ctx, EthHdr::LEN + 8)?;
            dst_addr = read_addr16(ctx, EthHdr::LEN + 24)?;
            family = FAMILY_V6;
            l4_off = EthHdr::LEN + Ipv6Hdr::LEN;
        }
        _ => return Ok(xdp_action::XDP_PASS),
    }

    let bucket = match proto {
        IpProto::Tcp => PROTO_TCP,
        IpProto::Udp => PROTO_UDP,
        IpProto::Icmp => PROTO_ICMP,
        _ => PROTO_OTHER,
    };

    let len = (ctx.data_end() - ctx.data()) as u64;
    // Single combined lookup updates both counters.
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
        }
        _ => {}
    }

    let key = FlowKey {
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        protocol: proto as u8,
        family,
        _pad: [0; 2],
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
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            len: len as u16,
            protocol: key.protocol,
            tcp_flags,
            family,
            _pad: [0; 7],
        });
        entry.submit(0);
    }

    // DNS summary on UDP/53 in either direction when enabled.
    let dns_enabled = CONFIG.get(2).map(|v| *v).unwrap_or(0);
    if dns_enabled == 1
        && proto == IpProto::Udp
        && (u16::from_be(src_port) == 53 || u16::from_be(dst_port) == 53)
    {
        let _ = emit_dns(ctx, l4_off, src_addr, dst_addr, family, now);
    }

    // Sampled raw-frame capture, gated on CONFIG[0] and CONFIG[1].
    maybe_capture(ctx, now, len);

    Ok(xdp_action::XDP_PASS)
}

/// Parse a minimal DNS header + first question and submit a [`DnsEvent`].
fn emit_dns(
    ctx: &XdpContext,
    l4_off: usize,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
    family: u8,
    now: u64,
) -> Result<(), ()> {
    let dns_off = l4_off + UdpHdr::LEN;
    // header: id(2) flags(2) qdcount(2) ancount(2) nscount(2) arcount(2)
    let id: *const [u8; 2] = ptr_at(ctx, dns_off)?;
    let flags: *const [u8; 2] = ptr_at(ctx, dns_off + 2)?;
    let txn_id = u16::from_be_bytes(unsafe { *id });
    let flag_bytes = unsafe { *flags };
    let is_response = (flag_bytes[0] & 0x80 != 0) as u8;

    // Copy the raw question name (label format) up to DNS_NAME_CAP bytes.
    let qstart = dns_off + 12;
    let data_end = ctx.data_end();
    let qbase = (ctx.data() + qstart) as *const u8;
    let mut qname = [0u8; DNS_NAME_CAP];
    let mut i = 0usize;
    while i < DNS_NAME_CAP {
        let p = unsafe { qbase.add(i) };
        if (p as usize) + 1 > data_end {
            break;
        }
        let byte = unsafe { *p };
        let idx = i & (DNS_NAME_CAP - 1);
        qname[idx] = byte;
        i += 1;
        if byte == 0 {
            break;
        }
    }
    let qname_len = i as u16;

    // qtype/qclass follow the (zero-terminated) name; bound-check before read.
    let after = qstart + i;
    let mut qtype = 0u16;
    let mut qclass = 0u16;
    if let Ok(qt) = ptr_at::<[u8; 2]>(ctx, after) {
        qtype = u16::from_be_bytes(unsafe { *qt });
    }
    if let Ok(qc) = ptr_at::<[u8; 2]>(ctx, after + 2) {
        qclass = u16::from_be_bytes(unsafe { *qc });
    }

    if let Some(mut entry) = DNS_EVENTS.reserve::<DnsEvent>(0) {
        entry.write(DnsEvent {
            timestamp_ns: now,
            src_addr,
            dst_addr,
            txn_id,
            qtype,
            qclass,
            qname_len,
            family,
            is_response,
            _pad: [0; 6],
            qname,
        });
        entry.submit(0);
    }
    Ok(())
}

/// Sample the frame for pcap export when capture is enabled and this packet's
/// per-CPU index hits the sampling stride.
fn maybe_capture(ctx: &XdpContext, now: u64, orig_len: u64) {
    let enabled = CONFIG.get(0).map(|v| *v).unwrap_or(0);
    if enabled != 1 {
        return;
    }
    let modulo = CONFIG.get(1).map(|v| *v).unwrap_or(1).max(1) as u64;

    let idx = if let Some(p) = PKT_INDEX.get_ptr_mut(0) {
        let cur = unsafe { *p };
        unsafe { *p = cur.wrapping_add(1) };
        cur
    } else {
        return;
    };
    if idx % modulo != 0 {
        return;
    }

    let start = ctx.data();
    let end = ctx.data_end();
    let avail = end.saturating_sub(start);
    let cap_len = if avail < CAP_SNAPLEN { avail } else { CAP_SNAPLEN };
    let base = start as *const u8;

    if let Some(mut entry) = CAPTURE.reserve::<CaptureEvent>(0) {
        let mut ev = CaptureEvent {
            timestamp_ns: now,
            orig_len: orig_len as u16,
            cap_len: cap_len as u16,
            _pad: [0; 4],
            data: [0u8; CAP_SNAPLEN],
        };
        // Bounded, masked copy with an explicit data_end check each iteration.
        let mut i = 0usize;
        while i < CAP_SNAPLEN {
            if i >= cap_len {
                break;
            }
            let p = unsafe { base.add(i) };
            if (p as usize) + 1 > end {
                break;
            }
            let didx = i & (CAP_SNAPLEN - 1);
            ev.data[didx] = unsafe { *p };
            i += 1;
        }
        entry.write(ev);
        entry.submit(0);
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
