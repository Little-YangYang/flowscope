//! Decoding of DNS names from their on-the-wire label format.
//!
//! The eBPF side copies the raw query section verbatim into [`DnsEvent::qname`]
//! without interpreting it; all parsing happens here in user space where we are
//! free of the verifier's bounded-loop constraints.

/// Decode a DNS name in label wire format into a dotted string.
///
/// The wire format is a sequence of length-prefixed labels terminated by a zero
/// length octet: `[3]www[7]example[3]com[0]`. Decoding stops at the terminating
/// zero, when `len` bytes have been consumed, or if a label would run past the
/// available bytes (a truncated capture). Compression pointers (`0xc0` prefix)
/// are not followed — the kernel copies a single contiguous run of bytes, so
/// there is nothing to point at — and are treated as a stop condition.
pub fn decode_qname(bytes: &[u8], len: usize) -> String {
    let end = len.min(bytes.len());
    let mut out = String::new();
    let mut pos = 0usize;

    while pos < end {
        let label_len = bytes[pos] as usize;
        // Zero length terminates the name; a compression pointer (top two bits
        // set) cannot be resolved from a flat copy, so we stop there too.
        if label_len == 0 || label_len & 0xc0 != 0 {
            break;
        }
        pos += 1;
        // A label that runs past the captured bytes means the name was
        // truncated on the wire or in the snap window: emit what we have.
        if pos + label_len > end {
            break;
        }
        if !out.is_empty() {
            out.push('.');
        }
        for &b in &bytes[pos..pos + label_len] {
            // Printable ASCII passes through; anything else is escaped so the
            // output stays loggable.
            if b.is_ascii_graphic() {
                out.push(b as char);
            } else {
                out.push('?');
            }
        }
        pos += label_len;
    }

    out
}

/// Numeric DNS record type to a short mnemonic, falling back to the raw number.
pub fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        255 => "ANY".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `[3]www[7]example[3]com[0]` decodes to the dotted name.
    #[test]
    fn decodes_simple_name() {
        let buf = b"\x03www\x07example\x03com\x00";
        assert_eq!(decode_qname(buf, buf.len()), "www.example.com");
    }

    /// A single-label name has no separators.
    #[test]
    fn decodes_single_label() {
        let buf = b"\x09localhost\x00";
        assert_eq!(decode_qname(buf, buf.len()), "localhost");
    }

    /// An empty / root name decodes to the empty string.
    #[test]
    fn decodes_root_as_empty() {
        let buf = b"\x00";
        assert_eq!(decode_qname(buf, buf.len()), "");
    }

    /// A label whose length runs past the captured bytes stops cleanly with the
    /// labels decoded so far rather than reading out of bounds.
    #[test]
    fn stops_on_truncated_label() {
        // Declares a 7-byte label but only 3 bytes follow.
        let buf = b"\x03www\x07exa";
        assert_eq!(decode_qname(buf, buf.len()), "www");
    }

    /// `len` shorter than the buffer caps how much is read.
    #[test]
    fn respects_len_argument() {
        let buf = b"\x03www\x07example\x03com\x00";
        // Only the first label is within the first 4 bytes.
        assert_eq!(decode_qname(buf, 4), "www");
    }

    /// A compression pointer is treated as a stop condition.
    #[test]
    fn stops_on_compression_pointer() {
        let buf = b"\x03www\xc0\x0c";
        assert_eq!(decode_qname(buf, buf.len()), "www");
    }

    #[test]
    fn maps_known_qtypes() {
        assert_eq!(qtype_name(1), "A");
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(4242), "4242");
    }
}
