//! Command-line surface for the flowscope loader.
//!
//! Every field that can also live in the config file is `Option<_>` with no
//! clap default, so [`crate::config::Settings::resolve`] can tell "the user
//! asked for X" apart from "the user said nothing".

use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use serde::Deserialize;

/// How the periodic flow report is rendered to stdout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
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

    /// Write sampled frames to this pcap file.
    #[arg(long)]
    pub pcap: Option<PathBuf>,

    /// Capture one frame out of every `sample` packets (per CPU).
    #[arg(long, default_value_t = 100)]
    pub sample: u64,

    /// Path to a TOML configuration file.
    #[arg(short, long)]
    pub config: Option<PathBuf>,
}
