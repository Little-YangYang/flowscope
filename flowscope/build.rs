use anyhow::{anyhow, Context as _};
use aya_build::cargo_metadata;

fn main() -> anyhow::Result<()> {
    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("failed to run `cargo metadata`")?;
    let ebpf_package = packages
        .into_iter()
        .find(|cargo_metadata::Package { name, .. }| name == "flowscope-ebpf")
        .ok_or_else(|| anyhow!("`flowscope-ebpf` package not found in workspace"))?;
    aya_build::build_ebpf([ebpf_package])?;
    Ok(())
}
