//! Integration tests exercising the public `flowscope` library API.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use flowscope::flow::Flow;
use flowscope::{analysis, dns};

fn flow(src_ip: [u8; 4], src_port: u16, packets: u64, bytes: u64) -> Flow {
    Flow {
        src: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(src_ip)), src_port),
        dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
        protocol: 6,
        packets,
        bytes,
        syn: 0,
        fin: 0,
        rst: 0,
        last_seen_ns: 0,
    }
}

#[test]
fn top_talkers_orders_and_truncates() {
    let flows = vec![
        flow([1, 1, 1, 1], 5000, 1, 100),
        flow([2, 2, 2, 2], 5000, 4, 4_000),
        flow([3, 3, 3, 3], 5000, 2, 2_000),
    ];

    let talkers = analysis::top_talkers(&flows, 2);
    assert_eq!(talkers.len(), 2);
    assert_eq!(talkers[0].addr, IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)));
    assert_eq!(talkers[0].bytes, 4_000);
    assert_eq!(talkers[1].addr, IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3)));
}

#[test]
fn json_serialisation_contains_expected_fields() {
    // The public `Flow` and `HostTotal` types are `Serialize`, so the same JSON
    // the `output` module emits can be reproduced here from the library API.
    let flows = vec![flow([8, 8, 8, 8], 5000, 4, 4_000)];
    let talkers = analysis::top_talkers(&flows, 4);

    let flows_json = serde_json::to_string(&flows).expect("flows serialise");
    assert!(flows_json.contains("8.8.8.8"));
    assert!(flows_json.contains("\"bytes\":4000"));

    let talkers_json = serde_json::to_string(&talkers).expect("talkers serialise");
    assert!(talkers_json.contains("8.8.8.8"));
}

#[test]
fn decode_qname_round_trips() {
    let buf = b"\x03www\x07example\x03org\x00";
    assert_eq!(dns::decode_qname(buf, buf.len()), "www.example.org");
}
