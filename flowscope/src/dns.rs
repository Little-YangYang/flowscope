//! Decoding of raw DNS QNAME label bytes captured by the eBPF program.
//!
//! The wire format is a sequence of length-prefixed labels terminated by a
//! zero byte: `[len][label bytes][len][label bytes]...[0]`. We join the labels
//! with `.` and stop at the terminator, the end of the captured slice, or the
//! first length byte that would overrun what we hold.

/// Decode up to `len` bytes of `bytes` (DNS label format) into a dotted name.
///
/// Compression pointers (high two bits of a length byte set) are not followed;
/// we stop gracefully if we encounter one, returning whatever was decoded so
/// far. An empty or root-only name decodes to `"."`.
pub fn decode_qname(bytes: &[u8], len: usize) -> String {
    let end = len.min(bytes.len());
    let mut out = String::new();
    let mut i = 0usize;

    while i < end {
        let label_len = bytes[i] as usize;
        if label_len == 0 {
            break;
        }
        // 0xC0 marks a compression pointer; we do not resolve those here.
        if label_len & 0xC0 != 0 {
            break;
        }
        i += 1;
        if i + label_len > end {
            break;
        }
        if !out.is_empty() {
            out.push('.');
        }
        for &b in &bytes[i..i + label_len] {
            // Render printable ASCII verbatim, escape anything else.
            if b.is_ascii_graphic() || b == b'-' || b == b'_' {
                out.push(b as char);
            } else {
                out.push('?');
            }
        }
        i += label_len;
    }

    if out.is_empty() {
        out.push('.');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_simple_name() {
        // 3"www"7"example"3"com"0
        let wire = b"\x03www\x07example\x03com\x00";
        assert_eq!(decode_qname(wire, wire.len()), "www.example.com");
    }

    #[test]
    fn stops_at_terminator() {
        let wire = b"\x02hi\x00garbage";
        assert_eq!(decode_qname(wire, wire.len()), "hi");
    }

    #[test]
    fn handles_root() {
        let wire = b"\x00";
        assert_eq!(decode_qname(wire, wire.len()), ".");
    }

    #[test]
    fn bounded_by_len() {
        let wire = b"\x05short";
        // Claim only 3 bytes are valid; the label would overrun, so nothing.
        assert_eq!(decode_qname(wire, 3), ".");
    }

    #[test]
    fn ignores_compression_pointer() {
        let wire = b"\x03abc\xc0\x0c";
        assert_eq!(decode_qname(wire, wire.len()), "abc");
    }
}
