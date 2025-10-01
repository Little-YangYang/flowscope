# flowscope

> eBPF-powered network flow capture & analysis, built on [aya](https://aya-rs.dev).

`flowscope` attaches an XDP program to a network interface, accounts traffic per
flow inside the kernel, and streams packet metadata to user space for live
analysis.

Status: **work in progress.**

## License

Dual-licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT)
at your option.
