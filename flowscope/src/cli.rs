//! Command-line interface, parsed with `clap`'s derive API.

use clap::{Parser, ValueEnum};

/// Report rendering format.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Human-readable aligned columns.
    Table,
    /// Machine-readable JSON document.
    Json,
}

/// flowscope — an eBPF/XDP flow monitor.
#[derive(Parser, Debug)]
#[command(name = "flowscope", version, about = "eBPF/XDP flow monitor")]
pub struct Args {
    /// Network interface to attach the XDP program to.
    #[arg(default_value_t = flowscope_common::DEFAULT_IFACE.to_string())]
    pub iface: String,

    /// Seconds between flow-table reports.
    #[arg(short, long, default_value_t = 5)]
    pub interval: u64,

    /// Number of top talkers / flows to display.
    #[arg(short, long, default_value_t = 10)]
    pub top: usize,

    /// Evict flows idle for longer than this many seconds.
    #[arg(long, default_value_t = 60)]
    pub idle_timeout: u64,

    /// Output format for each report.
    #[arg(short, long, value_enum, default_value = "table")]
    pub format: Format,
}
