use anyhow::Result;

fn main() -> Result<()> {
    println!(
        "flowscope: default interface = {}",
        flowscope_common::DEFAULT_IFACE
    );
    Ok(())
}
