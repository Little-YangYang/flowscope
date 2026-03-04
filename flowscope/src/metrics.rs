//! A minimal Prometheus exposition endpoint.
//!
//! We deliberately avoid pulling in an HTTP framework: the surface we need is
//! tiny (answer any `GET` with a fixed text body) so a hand-rolled HTTP/1.1
//! responder over a `tokio` `TcpListener` keeps the dependency tree small and
//! the behaviour easy to reason about. The exposition body is owned by an
//! `Arc<Mutex<String>>` that the main loop refreshes on every tick; each
//! incoming request simply snapshots and serves the current contents.

use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{debug, warn};

use flowscope_common::PROTO_NAMES;

/// Shared, mutable Prometheus exposition body served to every scrape.
pub type MetricsBody = Arc<Mutex<String>>;

/// Snapshot of the counters rendered into the exposition body each tick.
#[derive(Clone, Copy, Debug, Default)]
pub struct MetricsSnapshot {
    /// Per-protocol packet totals, indexed like [`PROTO_NAMES`].
    pub packets: [u64; PROTO_NAMES.len()],
    /// Per-protocol byte totals, indexed like [`PROTO_NAMES`].
    pub bytes: [u64; PROTO_NAMES.len()],
    /// Number of live flows in the kernel map.
    pub flows: u64,
    /// Packet metadata events consumed from the ring buffer so far.
    pub packet_events: u64,
    /// DNS queries observed so far.
    pub dns_queries: u64,
}

/// Render `snapshot` into a Prometheus text-exposition document.
pub fn render_prometheus(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(1024);

    out.push_str("# HELP flowscope_packets_total Packets observed per L4 protocol.\n");
    out.push_str("# TYPE flowscope_packets_total counter\n");
    for (i, name) in PROTO_NAMES.iter().enumerate() {
        out.push_str(&format!(
            "flowscope_packets_total{{proto=\"{name}\"}} {}\n",
            snapshot.packets[i]
        ));
    }

    out.push_str("# HELP flowscope_bytes_total Bytes observed per L4 protocol.\n");
    out.push_str("# TYPE flowscope_bytes_total counter\n");
    for (i, name) in PROTO_NAMES.iter().enumerate() {
        out.push_str(&format!(
            "flowscope_bytes_total{{proto=\"{name}\"}} {}\n",
            snapshot.bytes[i]
        ));
    }

    out.push_str("# HELP flowscope_flows Number of live flows tracked in the kernel.\n");
    out.push_str("# TYPE flowscope_flows gauge\n");
    out.push_str(&format!("flowscope_flows {}\n", snapshot.flows));

    out.push_str("# HELP flowscope_packet_events_total Packet metadata events streamed to user space.\n");
    out.push_str("# TYPE flowscope_packet_events_total counter\n");
    out.push_str(&format!(
        "flowscope_packet_events_total {}\n",
        snapshot.packet_events
    ));

    out.push_str("# HELP flowscope_dns_queries_total DNS queries observed.\n");
    out.push_str("# TYPE flowscope_dns_queries_total counter\n");
    out.push_str(&format!(
        "flowscope_dns_queries_total {}\n",
        snapshot.dns_queries
    ));

    out
}

/// Bind `addr` and serve the shared `body` to every incoming HTTP request.
///
/// The returned future runs forever; spawn it on the runtime. A failure to
/// accept a single connection is logged and swallowed so a transient error
/// never tears down the exporter.
pub async fn serve(addr: String, body: MetricsBody) -> Result<()> {
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("failed to bind metrics listener on {addr}"))?;
    debug!("metrics endpoint listening on http://{addr}/metrics");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!("metrics accept failed: {e}");
                continue;
            }
        };
        let body = Arc::clone(&body);
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, body).await {
                debug!("metrics connection from {peer} ended: {e}");
            }
        });
    }
}

/// Read (and discard) one request line, then write the exposition body.
async fn handle_conn(mut stream: tokio::net::TcpStream, body: MetricsBody) -> Result<()> {
    // We only need to drain enough of the request to be polite; a single read
    // covers the request line and headers for any sane scraper.
    let mut buf = [0u8; 1024];
    let _ = stream.read(&mut buf).await?;

    let payload = {
        let guard = body.lock().await;
        guard.clone()
    };

    let response = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain; version=0.0.4\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        payload.len(),
        payload
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}
