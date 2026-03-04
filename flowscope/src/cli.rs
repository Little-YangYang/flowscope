//! Command-line surface for the flowscope loader.

use std::time::Duration;

use clap::{Parser, ValueEnum};

/// How the periodic flow report is rendered to stdout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Aligned, human-readable columns.
    Table,
    /// A single JSON document per report.
    Json,
}

impl Default for Format {
    fn default() -> Self {
        Format::Table
    }
}

/// flowscope — an XDP-based flow and packet observatory.
#[derive(Debug, Parser)]
#[command(name = "flowscope", version, about)]
pub struct Args {
    /// Network interface to attach the XDP program to.
    #[arg(short, long)]
    pub iface: Option<String>,

    /// Seconds between periodic flow reports.
    #[arg(long)]
    pub interval: Option<u64>,

    /// Number of top talkers to include in each report.
    #[arg(long)]
    pub top: Option<usize>,

    /// Drop flows whose last packet is older than this many seconds.
    #[arg(long)]
    pub idle_timeout: Option<u64>,

    /// Report rendering format.
    #[arg(long, value_enum)]
    pub format: Option<Format>,

    /// Address (host:port) to expose Prometheus metrics on.
    #[arg(long)]
    pub metrics_addr: Option<String>,
}

impl Args {
    /// The flow-report cadence as a [`Duration`], falling back to five seconds.
    pub fn interval_duration(&self) -> Duration {
        Duration::from_secs(self.interval.unwrap_or(5))
    }
}
