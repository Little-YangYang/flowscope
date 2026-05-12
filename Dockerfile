# syntax=docker/dockerfile:1

# ---- builder ----------------------------------------------------------------
# The user-space crate builds on stable, but flowscope-ebpf is compiled to BPF
# bytecode and needs nightly + rust-src + bpf-linker (and clang for the BPF
# target headers). aya-build invokes all of this from flowscope's build.rs.
FROM rust:bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends clang llvm \
    && rm -rf /var/lib/apt/lists/*

RUN rustup toolchain install nightly --component rust-src \
    && cargo install bpf-linker

WORKDIR /src
COPY . .
RUN cargo build --release --bin flowscope

# ---- runtime ----------------------------------------------------------------
# The eBPF object is embedded in the binary, so the runtime image only needs the
# single statically-referenced executable plus libc.
#
# Run with the capabilities required to load BPF and attach XDP, and share the
# host network namespace so the chosen interface is visible:
#
#   docker run --rm -it \
#     --cap-add=BPF --cap-add=NET_ADMIN --network host \
#     flowscope:0.1.0 --iface eth0
FROM debian:bookworm-slim AS runtime

COPY --from=builder /src/target/release/flowscope /usr/local/bin/flowscope

ENTRYPOINT ["/usr/local/bin/flowscope"]
