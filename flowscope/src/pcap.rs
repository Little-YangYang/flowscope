//! A tiny, hand-rolled writer for the classic (pre-pcapng) libpcap file
//! format. Only what flowscope emits is implemented: a single global header
//! followed by Ethernet-link-type records.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

/// Classic libpcap magic for microsecond, host-byte-order timestamps.
const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
const VERSION_MAJOR: u16 = 2;
const VERSION_MINOR: u16 = 4;
/// LINKTYPE_ETHERNET.
const LINKTYPE_ETHERNET: u32 = 1;

/// Streams captured frames to a `.pcap` file.
pub struct PcapWriter {
    out: BufWriter<File>,
    snaplen: u32,
}

impl PcapWriter {
    /// Create `path`, truncating any existing file, and write the global
    /// header. `snaplen` is recorded in the header and bounds record lengths.
    pub fn create<P: AsRef<Path>>(path: P, snaplen: u32) -> io::Result<Self> {
        let file = File::create(path)?;
        let mut out = BufWriter::new(file);

        out.write_all(&PCAP_MAGIC.to_ne_bytes())?;
        out.write_all(&VERSION_MAJOR.to_ne_bytes())?;
        out.write_all(&VERSION_MINOR.to_ne_bytes())?;
        out.write_all(&0i32.to_ne_bytes())?; // thiszone (GMT offset)
        out.write_all(&0u32.to_ne_bytes())?; // sigfigs
        out.write_all(&snaplen.to_ne_bytes())?; // snaplen
        out.write_all(&LINKTYPE_ETHERNET.to_ne_bytes())?; // network

        Ok(Self { out, snaplen })
    }

    /// Append one record. `ts_ns` is a monotonic/wall nanosecond timestamp,
    /// `orig_len` the on-wire frame length, and `data` the captured bytes
    /// (truncated to `snaplen`).
    pub fn write(&mut self, ts_ns: u64, orig_len: u32, data: &[u8]) -> io::Result<()> {
        let ts_sec = (ts_ns / 1_000_000_000) as u32;
        let ts_usec = ((ts_ns % 1_000_000_000) / 1_000) as u32;

        let incl_len = data.len().min(self.snaplen as usize) as u32;
        self.out.write_all(&ts_sec.to_ne_bytes())?;
        self.out.write_all(&ts_usec.to_ne_bytes())?;
        self.out.write_all(&incl_len.to_ne_bytes())?;
        self.out.write_all(&orig_len.to_ne_bytes())?;
        self.out.write_all(&data[..incl_len as usize])?;
        Ok(())
    }

    /// Flush any buffered records to disk.
    pub fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
