//! File-backed configuration and settings resolution.
//!
//! Every knob that can also be supplied on the command line is `Option<_>` in
//! both [`Config`] (the on-disk form) and [`crate::cli::Args`]. [`Settings`]
//! is the fully-resolved view the program actually runs against, computed with
//! the precedence **CLI flag > config file > built-in default**.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::cli::{Args, Format};

/// On-disk configuration. Absent keys fall through to the next layer.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub iface: Option<String>,
    pub interval: Option<u64>,
    pub top: Option<usize>,
    pub idle_timeout: Option<u64>,
    pub format: Option<Format>,
    pub metrics_addr: Option<String>,
    pub pcap: Option<PathBuf>,
    pub sample: Option<u64>,
}

impl Config {
    /// Parse a [`Config`] from a TOML file on disk.
    pub fn from_path(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let config: Config = toml::from_str(&text)
            .with_context(|| format!("failed to parse config file {}", path.display()))?;
        Ok(config)
    }
}

/// Fully-resolved runtime settings.
#[derive(Debug, Clone)]
pub struct Settings {
    pub iface: String,
    pub interval: Duration,
    pub top: usize,
    pub idle_timeout: Duration,
    pub format: Format,
    pub metrics_addr: Option<String>,
    pub pcap: Option<PathBuf>,
    pub sample: u64,
}

impl Settings {
    /// Resolve final settings from CLI args and an optional config file,
    /// applying CLI > file > default precedence per field.
    pub fn resolve(args: &Args, config: Option<Config>) -> Self {
        let config = config.unwrap_or_default();

        let iface = args
            .iface
            .clone()
            .or(config.iface)
            .unwrap_or_else(|| flowscope_common::DEFAULT_IFACE.to_string());
        let interval = args.interval.or(config.interval).unwrap_or(5);
        let top = args.top.or(config.top).unwrap_or(10);
        let idle_timeout = args.idle_timeout.or(config.idle_timeout).unwrap_or(300);
        let format = args.format.or(config.format).unwrap_or_default();
        let metrics_addr = args.metrics_addr.clone().or(config.metrics_addr);
        let pcap = args.pcap.clone().or(config.pcap);
        // `sample` has a clap default; the config value only applies when the
        // flag was left at that default.
        let sample = if args.sample != 100 {
            args.sample
        } else {
            config.sample.unwrap_or(100)
        };

        Settings {
            iface,
            interval: Duration::from_secs(interval),
            top,
            idle_timeout: Duration::from_secs(idle_timeout),
            format,
            metrics_addr,
            pcap,
            sample,
        }
    }
}
