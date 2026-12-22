//! The parts of a DNS message that matter here: the name asked for, the type, and how
//! many bytes the answers bring.

/// A question, or the answer to one.
#[derive(Debug, PartialEq, Eq)]
pub struct Dns {
    pub answer: bool,
    /// 0 fine, 3 no such name.
    pub code: u8,
    /// Labels of the name asked for, as sent. They are bytes, not text: tunnels use all 256.
    pub name: Vec<Vec<u8>>,
    pub kind: u16,
    /// Size of the data in the answer records.
    pub answer_bytes: usize,
}

fn be16(d: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?])))
}

/// Reads a name; returns it with the position behind it.
fn name(d: &[u8], start: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let (mut at, mut end, mut total) = (start, None, 0);
    let mut labels = Vec::new();
    loop {
        let length = usize::from(*d.get(at)?);
        match length {
            0 => return Some((labels, end.unwrap_or(at + 1))),
            1..=63 => {
                total += length + 1;
                if total > 255 {
                    return None;
                }
                labels.push(d.get(at + 1..at + 1 + length)?.to_vec());
                at += 1 + length;
            }
            192.. => {
                // The rest of the name stands earlier in the message. Only earlier: that
                // is the rule, and it is also what makes this loop end.
                let target = be16(d, at)? & 0x3fff;
                end.get_or_insert(at + 2);
                if target >= at {
                    return None;
                }
                at = target;
            }
            _ => return None,
        }
    }
}

impl Dns {
    pub fn parse(d: &[u8]) -> Option<Dns> {
        let flags = be16(d, 2)?;
        let (questions, answers) = (be16(d, 4)?, be16(d, 6)?);
        // Standard queries only; a zone update or a NOTIFY is something else.
        if flags >> 11 & 15 != 0 || questions != 1 {
            return None;
        }
        let (asked, mut at) = name(d, 12)?;
        let kind = be16(d, at)? as u16;
        at += 4;
        let mut answer_bytes = 0;
        for _ in 0..answers {
            // An answer cut off by the capture still counts with what is there.
            let Some((_, after)) = name(d, at) else { break };
            let Some(length) = be16(d, after + 8) else { break };
            answer_bytes += length.min(d.len().saturating_sub(after + 10));
            at = after + 10 + length;
        }
        Some(Dns { answer: flags >> 15 == 1, code: (flags & 15) as u8, name: asked, kind, answer_bytes })
    }
}

/// The name of a record type, or its number.
pub fn kind_name(kind: u16) -> String {
    let known = match kind {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        10 => "NULL",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        25 => "KEY",
        28 => "AAAA",
        33 => "SRV",
        43 => "DS",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        257 => "CAA",
        _ => return format!("TYPE{kind}"),
    };
    known.to_string()
}
