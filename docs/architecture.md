# flowscope architecture

This document describes how flowscope is put together: the split between the
kernel-resident eBPF program and the user-space loader, the maps that bridge
them, the wire-event types, and a few subtleties (byte order, the eviction
clock) that are easy to get wrong.

## The kernel / user-space boundary

flowscope is two programs that share one set of type definitions:

- **`flowscope-ebpf`** is a `no_std`, `no_main` crate compiled to BPF bytecode
  (`bpfel-unknown-none`). It runs in the XDP hook on every ingress frame. It
  parses headers, updates counters and the flow table, and pushes events onto
  ring buffers. It never allocates, never blocks, and always returns
  `XDP_PASS` — on any parse error it bails out early and still passes the
  frame, so flowscope is observation-only and cannot break connectivity.

- **`flowscope`** is the user-space loader (a tokio binary). It loads and
  attaches the program with aya, reads the maps on a timer, drains the ring
  buffers as they become readable, and turns the raw records into reports,
  metrics and `pcap` output.

- **`flowscope-common`** holds the `#[repr(C)]` types used on both sides. It is
  `no_std` for the eBPF target and gains `unsafe impl aya::Pod` for every map
  key/value and ring event under the `user` feature so the loader can move them
  in and out of maps safely.

The two binaries must agree byte-for-byte on every shared struct. That is why
the structs are `#[repr(C)]` with explicit `_pad` fields: the verifier requires
map keys to have no uninitialised padding, and a layout mismatch between kernel
and user space would silently corrupt every read.

## Byte-order handling

Addresses and ports are stored **in network byte order** exactly as they appear
on the wire — that is what the kernel program has on hand, and storing them
verbatim keeps the hot path free of byte swaps. Conversion happens once, in user
space, at display/serialisation time:

- ports are read with `u16::from_be`;
- IPv4 addresses are rebuilt from the first four bytes of the 16-byte address
  field; IPv6 addresses use all sixteen.

The flow key carries a `family` byte (`FAMILY_V4` / `FAMILY_V6`) so user space
knows which interpretation to apply when decoding a `FlowKey` into a
`SocketAddr`.

## Maps

| Map | Type | Size | Purpose |
|-----|------|------|---------|
| `PROTO_STATS` | `PerCpuArray<ProtoCounter>` | `MAX_PROTOS` (4) | per-protocol packet + byte totals; per-CPU to avoid contention, summed in user space |
| `FLOWS` | `HashMap<FlowKey, FlowStats>` | 65536 | per-flow packet/byte counts and SYN/FIN/RST tallies |
| `EVENTS` | `RingBuf` | 256 KiB | per-packet `PacketEvent` metadata stream |
| `DNS_EVENTS` | `RingBuf` | 256 KiB | parsed `DnsEvent` records for UDP/53 traffic |
| `CAPTURE` | `RingBuf` | 1 MiB | sampled raw frames (`CaptureEvent`) for pcap export |
| `CONFIG` | `Array<u32>` | 4 | runtime switches set by user space at startup |

`CONFIG` indices: `0` = capture enabled, `1` = sample modulo, `2` = DNS enabled.
The user-space loader writes these once after attaching so the kernel program
can cheaply gate the optional features without a rebuild.

`PROTO_STATS` is per-CPU: each CPU updates its own slot lock-free, and user
space sums the per-CPU values when it reads. The flow `HashMap` is sized for
64 K concurrent flows; once full, new flows are simply not inserted (the packet
is still counted in `PROTO_STATS` and passed), and idle eviction keeps the
table from staying full.

## Event types

All ring events are `#[repr(C)]` and `Copy`. The larger ones omit `Debug`
because Rust does not derive it for arrays longer than 32 elements.

- **`PacketEvent`** (56 bytes) — timestamp, 16-byte src/dst addresses, ports,
  length, protocol, TCP flags and family. One per observed packet.
- **`DnsEvent`** — timestamp, addresses, transaction id, qtype/qclass, the
  QNAME length and up to `DNS_NAME_CAP` (192) bytes of raw label-format QNAME.
  User space decodes the labels (`dns::decode_qname`).
- **`CaptureEvent`** — timestamp, original and captured lengths, and up to
  `CAP_SNAPLEN` (256) bytes of the Ethernet frame, written verbatim to the
  `pcap` file.

Ring buffers decouple the kernel's per-packet rate from user space's wakeups:
the kernel reserves/commits, user space drains in bounded batches per wakeup so
a flood cannot starve the periodic report tick.

## Eviction clock alignment

Flow timestamps (`first_seen_ns` / `last_seen_ns`) are written by the kernel
using `bpf_ktime_get_ns()`, which returns nanoseconds on the **monotonic**
clock (`CLOCK_MONOTONIC`), unaffected by wall-clock adjustments.

User-space idle eviction must compare against the *same* clock, so it reads the
current time via `flow::monotonic_ns()` (a `libc::clock_gettime(CLOCK_MONOTONIC)`
wrapper) rather than the wall clock. `FlowTable::evict_idle(now_ns)` computes a
cutoff of `now_ns - idle_timeout`, collects every key whose `last_seen_ns` is
older than the cutoff during a single iteration pass, and only then removes them
(removing while iterating an aya map is unsound). Mixing wall-clock time with
the kernel's monotonic timestamps would make eviction wildly inaccurate after
any clock step, which is why the clocks are deliberately aligned.
