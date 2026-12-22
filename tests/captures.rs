//! Capture formats, hostile input and ordinary traffic, with packets built here.

use burrow::capture::{self, Totals};
use burrow::detect::{Detector, Finding};
use burrow::dns::Dns;
use burrow::report;

fn question(name: &[&[u8]], kind: u16) -> Vec<u8> {
    let mut d = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name {
        d.push(label.len() as u8);
        d.extend_from_slice(label);
    }
    d.push(0);
    d.extend_from_slice(&kind.to_be_bytes());
    d.extend_from_slice(&[0, 1]);
    d
}

fn udp(payload: &[u8], from: u16, to: u16) -> Vec<u8> {
    let mut u = Vec::new();
    for v in [from, to, 8 + payload.len() as u16, 0] {
        u.extend_from_slice(&v.to_be_bytes());
    }
    u.extend_from_slice(payload);
    u
}

fn ipv4(protocol: u8, fragment: u16, segment: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&(20 + segment.len() as u16).to_be_bytes());
    p.extend_from_slice(&[0, 1]);
    p.extend_from_slice(&fragment.to_be_bytes());
    p.extend_from_slice(&[64, protocol, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1]);
    p.extend_from_slice(segment);
    p
}

fn ethernet(kind: [u8; 2], packet: &[u8]) -> Vec<u8> {
    [&[2; 12][..], &kind, packet].concat()
}

fn pcap(link: u32, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut f = Vec::new();
    for v in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, link] {
        f.extend_from_slice(&v.to_le_bytes());
    }
    for (i, p) in packets.iter().enumerate() {
        for v in [1000 + i as u32, 0, p.len() as u32, p.len() as u32] {
            f.extend_from_slice(&v.to_le_bytes());
        }
        f.extend_from_slice(p);
    }
    f
}

/// What is seen of each message: name and kind.
fn seen(file: &[u8]) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    capture::read(file, |m| {
        let d = Dns::parse(m.data).expect("a DNS message");
        out.push((String::from_utf8(d.name.join(&b'.')).unwrap(), d.kind));
    })
    .unwrap();
    out
}

#[test]
fn every_supported_envelope() {
    let q = question(&[b"www", b"example", b"com"], 16);
    let v4 = ipv4(17, 0, &udp(&q, 4000, 53));
    let mut v6 = vec![0x60, 0, 0, 0];
    let segment = udp(&q, 4000, 53);
    let hop_by_hop = [17u8, 0, 1, 4, 0, 0, 0, 0];
    v6.extend_from_slice(&(8 + segment.len() as u16).to_be_bytes());
    v6.extend_from_slice(&[0, 64]);
    v6.extend_from_slice(&[1; 32]);
    v6.extend_from_slice(&hop_by_hop);
    v6.extend_from_slice(&segment);
    let mut tcp = vec![0x0f, 0xa0, 0, 53, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1];
    for _ in 0..2 {
        tcp.extend_from_slice(&(q.len() as u16).to_be_bytes());
        tcp.extend_from_slice(&q);
    }
    let one = vec![("www.example.com".to_string(), 16)];
    assert_eq!(seen(&pcap(1, &[ethernet([8, 0], &v4)])), one, "ethernet");
    assert_eq!(seen(&pcap(1, &[ethernet([0x86, 0xdd], &v6)])), one, "IPv6 with an extension header");
    assert_eq!(seen(&pcap(1, &[ethernet([0x81, 0], &[&[0, 5, 8, 0][..], &v4].concat())])), one, "VLAN");
    assert_eq!(seen(&pcap(101, std::slice::from_ref(&v4))), one, "raw");
    assert_eq!(seen(&pcap(113, &[[&[0; 14][..], &[8, 0], &v4].concat()])), one, "Linux any, old");
    assert_eq!(seen(&pcap(276, &[[&[8, 0][..], &[0; 18], &v4].concat()])), one, "Linux any, new");
    assert_eq!(seen(&pcap(0, &[[&[2, 0, 0, 0][..], &v4].concat()])), one, "BSD loopback");
    assert_eq!(seen(&pcap(1, &[ethernet([8, 0], &ipv4(6, 0, &tcp))])).len(), 2, "two messages in one TCP segment");
    assert_eq!(seen(&pcap(1, &[ethernet([8, 0], &ipv4(17, 100, &udp(&q, 4000, 53)))])).len(), 0, "a later fragment is not read as a header");
    assert_eq!(seen(&pcap(1, &[ethernet([8, 0], &ipv4(17, 0, &udp(&q, 4000, 5353)))])).len(), 0, "another port");
    assert_eq!(seen(&pcap(1, &[ethernet([8, 6], &v4)])).len(), 0, "not IP");
}

#[test]
fn other_files_are_refused_and_short_ones_reported() {
    for bad in [&b""[..], b"ab", b"hello world, this is text", &[0x1f, 0x8b, 8, 0], &[0xd4, 0xc3, 0xb2, 0xa1, 2]] {
        assert!(capture::read(bad, |_| {}).is_err());
    }
    let whole = pcap(1, &[ethernet([8, 0], &ipv4(17, 0, &udp(&question(&[b"a", b"b", b"c"], 1), 9, 53)))]);
    assert_eq!(capture::read(&whole[..], |_| {}).unwrap(), Totals { packets: 1, messages: 1, cut_short: false });
    assert!(capture::read(&whole[..whole.len() - 1], |_| {}).unwrap().cut_short);
    let mut huge = pcap(1, &[vec![0; 60]]);
    huge[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(capture::read(&huge[..], |_| {}).is_err(), "must not try to allocate four gigabytes");
}

#[test]
fn names_that_point_to_themselves_end() {
    let mut d = question(&[b"a"], 1);
    d.truncate(12);
    d.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert_eq!(Dns::parse(&d), None);
    d[13] = 13;
    assert_eq!(Dns::parse(&d), None);
}

fn judge(names: impl Iterator<Item = (Vec<Vec<u8>>, u16)>) -> Vec<Finding> {
    let packets: Vec<Vec<u8>> = names.map(|(n, kind)| ipv4(17, 0, &udp(&question(&n.iter().map(Vec::as_slice).collect::<Vec<_>>(), kind), 4000, 53))).collect();
    let mut d = Detector::default();
    capture::read(&pcap(101, &packets)[..], |m| d.add(&m)).unwrap();
    d.finish()
}

fn labels(text: &str) -> Vec<Vec<u8>> {
    text.split('.').map(|l| l.as_bytes().to_vec()).collect()
}

#[test]
fn a_tunnel_after_a_crowd_is_still_found() {
    let mut s = 11;
    let crowd = (0..450_000).map(|i| (labels(&format!("www.site{i}.example")), 1));
    let tunnel: Vec<_> =
        (0..200).map(|_| (labels(&format!("{:016x}{:016x}{:016x}.t.evil.example", random(&mut s), random(&mut s), random(&mut s))), 16)).collect();
    let f = judge(crowd.chain(tunnel));
    assert_eq!((f.len(), f[0].domain.as_str(), f[0].verdict()), (1, "evil.example", "tunnel"));
}

/// A small generator, so that no random number crate is needed.
fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn look_alikes_are_not_called_tunnels() {
    let mut s = 7;
    let mut hex = |n: usize| -> String { (0..n).map(|_| format!("{:x}", random(&mut s) % 16)).collect() };
    let block_list = judge((0..2000).map(|i| (labels(&format!("{}.{}.51.198.zen.blocklist.example", i % 256, i / 8)), 16)));
    assert!(block_list[0].score < 50, "{:?}", block_list[0].reasons);
    let cdn: Vec<_> = (0..300).map(|_| (labels(&format!("d{}.cloudfront.net", hex(13))), 1)).collect();
    let cdn = judge(cdn.into_iter());
    assert!(cdn[0].score < 50, "{:?}", cdn[0].reasons);
    let cloud: Vec<_> = (0..400).map(|_| (labels(&format!("{}-{}-{}-{}-{}.blob.cloud.example", hex(8), hex(4), hex(4), hex(4), hex(12))), 1)).collect();
    let cloud = judge(cloud.into_iter());
    assert_eq!((cloud[0].verdict(), cloud[0].uuids), ("suspicious", true), "said, but not accused: {:?}", cloud[0].reasons);
    assert!(judge((0..5000).map(|_| (labels("telemetry.vendor.example"), 1))).is_empty(), "one name, many times");
    assert!(judge((0..500).map(|i| (labels(&format!("{i}.0.0.127.in-addr.arpa")), 12))).is_empty(), "reverse lookups");
}

#[test]
fn a_tunnel_hidden_in_capitals_only_counts_as_new_names() {
    let mut s = 3;
    let names: Vec<_> = (0..300)
        .map(|_| {
            let mut name = b"thequickbrownfoxjumpsoverthelazydogandrunsawayagain".to_vec();
            name.iter_mut().for_each(|c| {
                if random(&mut s) & 4 == 0 {
                    c.make_ascii_uppercase()
                }
            });
            (vec![name, b"Evil".to_vec(), b"eXample".to_vec()], 16)
        })
        .collect();
    let f = judge(names.into_iter());
    assert_eq!((f.len(), f[0].names, f[0].domain.as_str(), f[0].verdict()), (1, 300, "evil.example", "tunnel"), "{:?}", f[0].reasons);
}

#[test]
fn bytes_from_the_network_cannot_drive_the_terminal() {
    let names = (0..200u8).map(|i| (vec![[&b"\x1b[2J\x07\"\\"[..], &[i; 40]].concat(), b"e\x1bvil".to_vec(), b"example".to_vec()], 16));
    let f = judge(names);
    for text in [report::text(&f, &Totals::default(), true, false), report::json(&f, &Totals::default())] {
        assert!(text.contains("x1b") && text.bytes().all(|b| b == b'\n' || (0x20..0x7f).contains(&b)), "{text}");
    }
}

#[test]
fn damaged_captures_never_crash() {
    let dir = format!("{}/tests/data", env!("CARGO_MANIFEST_DIR"));
    let mut s = 20_261_222;
    for name in ["iodine-idle.pcap", "iodine-null.pcapng", "shell-exfil.pcap"] {
        let mut whole = std::fs::read(format!("{dir}/{name}")).unwrap();
        whole.truncate(6_000);
        for _ in 0..4_000 {
            let mut data = whole.clone();
            for _ in 0..=random(&mut s) % 12 {
                let at = random(&mut s) as usize % data.len();
                data[at] = match random(&mut s) % 4 {
                    0 => 0,
                    1 => 255,
                    _ => random(&mut s) as u8,
                };
            }
            data.truncate(1 + random(&mut s) as usize % data.len());
            let mut d = Detector::default();
            if let Ok(t) = capture::read(&data[..], |m| d.add(&m)) {
                let f = d.finish();
                let _ = report::text(&f, &t, true, true) + &report::json(&f, &t);
            }
        }
    }
}
