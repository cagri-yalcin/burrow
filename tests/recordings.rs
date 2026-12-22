//! Recordings of real tunnels, made with scripts/record_tunnels.sh.

use burrow::capture;
use burrow::detect::{Detector, Finding};
use std::fs::File;

fn look(file: &str) -> Vec<Finding> {
    let mut d = Detector::default();
    let path = format!("{}/tests/data/{file}", env!("CARGO_MANIFEST_DIR"));
    capture::read(File::open(path).unwrap(), |m| d.add(&m)).unwrap();
    assert_eq!(d.unreadable, 0, "{file}");
    d.finish()
}

#[test]
fn working_tunnels_are_found() {
    for (file, domain) in [
        ("iodine-null.pcapng", "tunnel.example"),
        ("iodine-download.pcap", "tunnel.example"),
        ("dns2tcp.pcap", "tunnel.example"),
        ("shell-exfil.pcap", "x.example"),
    ] {
        let f = look(file);
        assert_eq!(f.len(), 1, "{file}");
        assert_eq!((f[0].verdict(), f[0].domain.as_str(), f[0].client.to_string().as_str()), ("tunnel", domain, "10.53.0.2"), "{file}: {:?}", f[0].reasons);
    }
}

#[test]
fn an_idle_tunnel_is_suspicious_because_of_its_rhythm() {
    let f = look("iodine-idle.pcap");
    assert_eq!(f[0].verdict(), "suspicious");
    assert!(f[0].reasons.last().unwrap().text.contains("every 4.0 seconds"));
}
