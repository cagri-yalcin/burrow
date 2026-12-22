//! Text and JSON output.

use crate::capture::Totals;
use crate::detect::Finding;
use std::fmt::Write;

/// Shows bytes that are not plain characters as \xNN. The names come from the network,
/// and tunnels put every possible byte into them, terminal commands included.
pub fn printable(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => write!(out, "\\x{b:02x}").unwrap_or_default(),
        }
    }
    out
}

fn shorten(text: &str, limit: usize) -> String {
    // printable() leaves ASCII only, so cutting by bytes is safe.
    if text.len() <= limit {
        text.to_string()
    } else {
        format!("{}...", &text[..limit])
    }
}

fn duration(seconds: f64) -> String {
    match seconds {
        s if s < 90.0 => format!("{s:.0} seconds"),
        s if s < 5400.0 => format!("{:.0} minutes", s / 60.0),
        s => format!("{:.1} hours", s / 3600.0),
    }
}

pub fn text(findings: &[Finding], totals: &Totals, all: bool, color: bool) -> String {
    let paint = |code: &str, s: String| if color { format!("\x1b[{code}m{s}\x1b[0m") } else { s };
    let mut out = String::new();
    let mut shown = 0;
    for f in findings.iter().filter(|f| all || f.verdict() != "ordinary") {
        shown += 1;
        let (code, word) = match f.verdict() {
            "tunnel" => ("1;31", "TUNNEL"),
            "suspicious" => ("1;33", "SUSPICIOUS"),
            _ => ("2", "ordinary"),
        };
        let _ = writeln!(
            out,
            "{} {}  {} -> {}",
            paint(code, format!("{word:<10}")),
            paint(code, format!("{:>3}", f.score)),
            f.client,
            printable(f.domain.as_bytes())
        );
        for r in &f.reasons {
            let of = if r.out_of > 0 { format!("/{}", r.out_of) } else { String::new() };
            let _ = writeln!(out, "    {:>2}{of:<3}  {}", r.points, r.text);
        }
        if let Some(known) = f.known {
            let _ = writeln!(out, "    note   known for this: {known}");
        }
        if f.uuids {
            out.push_str("    note   the names are built around UUIDs, as cloud services do; look at who owns the domain\n");
        }
        let kinds: Vec<String> = f.kinds.iter().take(4).map(|(k, n)| format!("{k} {n}")).collect();
        let _ = writeln!(out, "    seen   {} in, {} out, over {}; {}", bytes(f.received), bytes(f.sent), duration(f.seconds), kinds.join(", "));
        let _ = writeln!(out, "    name   {}\n", shorten(&printable(&f.example), 110));
    }
    if shown == 0 {
        out.push_str("No domain looks like a tunnel.\n");
    }
    let _ = writeln!(
        out,
        "{} packets, {} DNS messages, {} domain(s) with enough names to judge{}",
        totals.packets,
        totals.messages,
        findings.len(),
        if totals.cut_short { "; the capture ends in the middle of a packet" } else { "" }
    );
    out
}

fn bytes(n: u64) -> String {
    if n < 10_000 {
        format!("{n} bytes")
    } else {
        format!("{:.0} kB", n as f64 / 1000.0)
    }
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
    out
}

pub fn json(findings: &[Finding], totals: &Totals) -> String {
    let items: Vec<String> = findings
        .iter()
        .map(|f| {
            let reasons: Vec<String> = f.reasons.iter().map(|r| format!("{{\"points\": {}, \"out_of\": {}, \"text\": {}}}", r.points, r.out_of, quote(&r.text))).collect();
            let kinds: Vec<String> = f.kinds.iter().map(|(k, n)| format!("{}: {n}", quote(k))).collect();
            format!(
                "    {{\"verdict\": \"{}\", \"score\": {}, \"client\": \"{}\", \"domain\": {}, \"known_service\": {}, \"uuids\": {},\n     \"queries\": {}, \"names\": {}, \"seconds\": {:.3}, \"bytes_out\": {}, \"bytes_in\": {},\n     \"types\": {{{}}}, \"example\": {},\n     \"reasons\": [{}]}}",
                f.verdict(), f.score, f.client, quote(&printable(f.domain.as_bytes())), f.known.map_or("null".into(), quote), f.uuids,
                f.queries, f.names, f.seconds, f.sent, f.received, kinds.join(", "), quote(&printable(&f.example)), reasons.join(", ")
            )
        })
        .collect();
    let list = if items.is_empty() { "[]".to_string() } else { format!("[\n{}\n  ]", items.join(",\n")) };
    format!(
        "{{\n  \"tool\": \"burrow {}\", \"packets\": {}, \"dns_messages\": {}, \"cut_short\": {},\n  \"domains\": {list}\n}}\n",
        env!("CARGO_PKG_VERSION"),
        totals.packets,
        totals.messages,
        totals.cut_short
    )
}
