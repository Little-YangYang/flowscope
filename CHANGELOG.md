# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-05-12

First tagged release. flowscope is a pure-aya XDP traffic observer with a tokio
user-space loader.

### Added

- XDP capture program that observes every ingress frame and always returns
  `XDP_PASS` (observation-only, never drops).
- Per-protocol packet and byte counters (TCP / UDP / ICMP / other) in a per-CPU
  array (`PROTO_STATS`).
- 5-tuple flow table (`FLOWS`) with packet/byte counts and SYN/FIN/RST tallies,
  plus user-space idle eviction aligned to the kernel monotonic clock.
- Ring-buffer packet event stream (`EVENTS`), drained in bounded batches per
  wakeup so a flood cannot starve the report tick.
- IPv4 and IPv6 support via a family-tagged flow key and 16-byte address fields.
- DNS query visibility: UDP/53 queries and responses parsed in the kernel
  (`DNS_EVENTS`) with user-space QNAME decoding.
- 802.1Q VLAN tag skipping before L3 parsing.
- Top-talkers analysis ranked by bytes.
- Prometheus metrics endpoint (packets/bytes per protocol, live flows, packet
  events, DNS queries).
- TOML configuration with CLI > file > default precedence.
- pcap export of sampled frames via a hand-rolled classic-format writer.
- JSON and table output modes.
- Graceful shutdown on `Ctrl-C` with a final summary.

[Unreleased]: https://github.com/Little-YangYang/flowscope/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Little-YangYang/flowscope/releases/tag/v0.1.0
