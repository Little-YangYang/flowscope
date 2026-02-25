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
    DnsEvent, FlowKey, FlowStats, PacketEvent, DNS_NAME_CAP, FAMILY_V4, FAMILY_V6, MAX_PROTOS,
    PROTO_ICMP, PROTO_OTHER, PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN,
};
use network_types::{
    eth::EthHdr,
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

/// Logical EtherType values, in host order, as they appear on the wire once
/// byte-swapped. Read raw off the packet so VLAN handling does not depend on
/// the `network_types::EtherType` enum representation.
const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021Q: u16 = 0x8100;
/// Length of one 802.1Q tag inserted between the MAC addresses and ethertype.
const VLAN_HDR_LEN: usize = 4;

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

/// DNS question stream for traffic on UDP port 53.
#[map]
static DNS_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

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
fn bucket_for(proto: IpProto) -> u32 {
    match proto {
        IpProto::Tcp => PROTO_TCP,
        IpProto::Udp => PROTO_UDP,
        IpProto::Icmp | IpProto::Ipv6Icmp => PROTO_ICMP,
        _ => PROTO_OTHER,
    }
}

/// Resolve the logical L3 ethertype and its byte offset, transparently
/// skipping a single 802.1Q VLAN tag if one is present after the Ethernet
/// header.
///
/// The ethertype field lives at offset 12 (`EthHdr::LEN - 2`) in network byte
/// order; we read it raw rather than via the `EtherType` enum so the result is
/// independent of that type's representation. Returns `(ethertype, l3_offset)`
/// where `l3_offset` is where the IPv4/IPv6 header begins. Only one tag level
/// is handled (no QinQ).
#[inline(always)]
fn resolve_l3(ctx: &XdpContext) -> Result<(u16, usize), ()> {
    let outer_ptr: *const u16 = ptr_at(ctx, EthHdr::LEN - 2)?;
    let outer = u16::from_be(unsafe { *outer_ptr });
    if outer == ETH_P_8021Q {
        // Inner ethertype follows the 4-byte tag, i.e. at EthHdr::LEN + 2.
        let inner_ptr: *const u16 = ptr_at(ctx, EthHdr::LEN + 2)?;
        let inner = u16::from_be(unsafe { *inner_ptr });
        return Ok((inner, EthHdr::LEN + VLAN_HDR_LEN));
    }
    Ok((outer, EthHdr::LEN))
}

#[xdp]
pub fn flowscope(ctx: XdpContext) -> u32 {
    match try_flowscope(&ctx) {
        Ok(action) => action,
        Err(()) => xdp_action::XDP_PASS,
    }
}

fn try_flowscope(ctx: &XdpContext) -> Result<u32, ()> {
    let (ether_type, l3_off) = resolve_l3(ctx)?;

    // Address slots are always 16 bytes; IPv4 lives in the first four.
    let mut src_addr = [0u8; 16];
    let mut dst_addr = [0u8; 16];
    let family;
    let proto;

    match ether_type {
        ETH_P_IPV4 => {
            let ip: *const Ipv4Hdr = ptr_at(ctx, l3_off)?;
            proto = unsafe { (*ip).proto };
            family = FAMILY_V4;
            let s = unsafe { (*ip).src_addr }.to_ne_bytes();
            let d = unsafe { (*ip).dst_addr }.to_ne_bytes();
            src_addr[0] = s[0];
            src_addr[1] = s[1];
            src_addr[2] = s[2];
            src_addr[3] = s[3];
            dst_addr[0] = d[0];
            dst_addr[1] = d[1];
            dst_addr[2] = d[2];
            dst_addr[3] = d[3];
        }
        ETH_P_IPV6 => {
            let ip: *const Ipv6Hdr = ptr_at(ctx, l3_off)?;
            proto = unsafe { (*ip).next_hdr };
            family = FAMILY_V6;
            // Read the two 16-byte addresses straight off the wire to avoid the
            // `in6_addr` union; src sits 8 bytes into the v6 header, dst 24.
            let s: *const [u8; 16] = ptr_at(ctx, l3_off + 8)?;
            let d: *const [u8; 16] = ptr_at(ctx, l3_off + 24)?;
            src_addr = unsafe { *s };
            dst_addr = unsafe { *d };
        }
        _ => return Ok(xdp_action::XDP_PASS),
    }

    let l3_len = match family {
        FAMILY_V4 => Ipv4Hdr::LEN,
        _ => Ipv6Hdr::LEN,
    };
    let bucket = bucket_for(proto);

    let len = (ctx.data_end() - ctx.data()) as u64;
    if let Some(p) = PACKETS.get_ptr_mut(bucket) {
        unsafe { *p += 1 };
    }
    if let Some(b) = BYTES.get_ptr_mut(bucket) {
        unsafe { *b += len };
    }

    // IPv4 options / IPv6 extension headers are not parsed; assume the base
    // header length computed above, anchored at the (possibly VLAN-shifted) L3
    // offset.
    let l4_off = l3_off + l3_len;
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
            // DNS rides on UDP/53 in either direction; ports are network order.
            let dns_port = 53u16.to_be();
            if src_port == dns_port || dst_port == dns_port {
                let dns_off = l4_off + UdpHdr::LEN;
                let _ = capture_dns(ctx, dns_off, &src_addr, &dst_addr, src_port, dst_port, family);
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
            src_addr: key.src_addr,
            dst_addr: key.dst_addr,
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

    Ok(xdp_action::XDP_PASS)
}

/// Parse a DNS message starting at `dns_off` and emit a [`DnsEvent`].
///
/// The fixed 12-byte DNS header gives us the transaction id, the QR bit, and
/// the question count; the question section that follows starts with the QNAME
/// in label format, which we copy verbatim (bounded) for user-space decoding.
#[inline(always)]
fn capture_dns(
    ctx: &XdpContext,
    dns_off: usize,
    src_addr: &[u8; 16],
    dst_addr: &[u8; 16],
    src_port: u16,
    dst_port: u16,
    family: u8,
) -> Result<(), ()> {
    // DNS header: id(2) flags(2) qdcount(2) ancount(2) nscount(2) arcount(2).
    let id_ptr: *const u16 = ptr_at(ctx, dns_off)?;
    let flags_ptr: *const u16 = ptr_at(ctx, dns_off + 2)?;
    let txn_id = u16::from_be(unsafe { *id_ptr });
    let flags = u16::from_be(unsafe { *flags_ptr });
    let is_response = ((flags >> 15) & 1) as u8;

    // QNAME begins right after the 12-byte header.
    let qname_start = dns_off + 12;
    let data_end = ctx.data_end();

    let mut buf = [0u8; DNS_NAME_CAP];
    let mut qname_len: u16 = 0;
    let mut i: usize = 0;
    while i < DNS_NAME_CAP {
        let idx = i & (DNS_NAME_CAP - 1);
        let p = ctx.data() + qname_start + idx;
        if p + 1 > data_end {
            break;
        }
        let b = unsafe { *(p as *const u8) };
        buf[idx] = b;
        qname_len = (idx + 1) as u16;
        // A zero byte terminates the QNAME label sequence.
        if b == 0 {
            break;
        }
        i += 1;
    }

    // QTYPE/QCLASS sit two u16s past the (variable-length) QNAME. Best-effort:
    // left at zero when the question is truncated beyond our capture window.
    let mut qtype: u16 = 0;
    let mut qclass: u16 = 0;
    let qtype_off = qname_start + qname_len as usize;
    if let Ok(t) = ptr_at::<u16>(ctx, qtype_off) {
        qtype = u16::from_be(unsafe { *t });
    }
    if let Ok(c) = ptr_at::<u16>(ctx, qtype_off + 2) {
        qclass = u16::from_be(unsafe { *c });
    }

    if let Some(mut entry) = DNS_EVENTS.reserve::<DnsEvent>(0) {
        entry.write(DnsEvent {
            timestamp_ns: unsafe { bpf_ktime_get_ns() },
            src_addr: *src_addr,
            dst_addr: *dst_addr,
            txn_id,
            qtype,
            qclass,
            qname_len,
            family,
            is_response,
            _pad: [0; 6],
            qname: buf,
        });
        entry.submit(0);
    }

    // Silence unused-arg warnings on builds where ports go unread.
    let _ = (src_port, dst_port);
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
