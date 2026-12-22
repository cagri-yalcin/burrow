//! Decides which domains are used to carry data.
//!
//! A name server answers questions; a tunnel uses the questions as envelopes. That
//! shows in four ways: no name is ever asked twice (a repeated question may be answered
//! from a cache and never arrive), there is room in the names or answers, the names do
//! not look like names, and the amount adds up. Each gives points and each is reported.

use crate::capture::Message;
use crate::dns::{kind_name, Dns};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

/// Fewer different names than this say nothing about a pattern.
pub const MIN_NAMES: usize = 20;
/// From here on a finding is called a tunnel, and from the second value on suspicious.
pub const TUNNEL: u32 = 70;
pub const SUSPICIOUS: u32 = 50;
/// Less than this over the whole recording is not called suspicious. A few cloud names
/// with long ids reach it too, and there is no telling them apart.
pub const MIN_BYTES: u64 = 3_000;
/// Memory limit per pair; what comes after is still counted, but not remembered.
const MAX_NAMES: usize = 200_000;
const MAX_PAIRS: usize = 200_000;
/// When that is reached, pairs with fewer names than this are forgotten. Nearly all are:
/// a client asks most domains for one or two names. A tunnel is back within seconds.
const WORTH_KEEPING: usize = 5;

#[derive(Default)]
struct Seen {
    queries: u64,
    names: HashSet<Vec<u8>>,
    name_bytes: u64,
    digits: u64,
    foreign: u64,
    with_uuid: u64,
    longest: Vec<u8>,
    kinds: BTreeMap<u16, u64>,
    answers: u64,
    answer_bytes: u64,
    failed: u64,
    times: Vec<f64>,
}

/// One reason for the score.
#[derive(Debug, Clone, PartialEq)]
pub struct Reason {
    pub points: u32,
    pub out_of: u32,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub client: IpAddr,
    pub domain: String,
    pub score: u32,
    pub reasons: Vec<Reason>,
    /// Services known to work this way on purpose.
    pub known: Option<&'static str>,
    /// The names are built around UUIDs, as cloud services do.
    pub uuids: bool,
    pub queries: u64,
    pub names: usize,
    pub seconds: f64,
    pub sent: u64,
    pub received: u64,
    pub kinds: Vec<(String, u64)>,
    /// The longest name, as sent.
    pub example: Vec<u8>,
}

impl Finding {
    pub fn verdict(&self) -> &'static str {
        match self.score {
            s if s >= TUNNEL => "tunnel",
            s if s >= SUSPICIOUS => "suspicious",
            _ => "ordinary",
        }
    }
}

#[derive(Default)]
pub struct Detector {
    pairs: HashMap<(IpAddr, Vec<u8>), Seen>,
    pub unreadable: u64,
    /// Too many different pairs; new ones were not looked at.
    pub full: bool,
}

impl Detector {
    pub fn add(&mut self, m: &Message<'_>) {
        let Some(dns) = Dns::parse(m.data) else {
            self.unreadable += 1;
            return;
        };
        // An answer must come from the server's side, a question must not.
        if dns.answer == m.to_server {
            self.unreadable += 1;
            return;
        }
        let lower: Vec<Vec<u8>> = dns.name.iter().map(|l| l.to_ascii_lowercase()).collect();
        let Some(split) = registered(&lower) else { return };
        let client = if dns.answer { m.target } else { m.source };
        let key = (client, lower[split..].join(&b'.'));
        if !self.pairs.contains_key(&key) && self.pairs.len() >= MAX_PAIRS {
            if !self.full {
                self.pairs.retain(|_, s| s.names.len() >= WORTH_KEEPING);
            }
            if self.pairs.len() >= MAX_PAIRS {
                self.full = true;
                return;
            }
        }
        let seen = self.pairs.entry(key).or_default();
        if dns.answer {
            seen.answers += 1;
            seen.answer_bytes += dns.answer_bytes as u64;
            seen.failed += u64::from(dns.code == 3);
            return;
        }
        seen.queries += 1;
        *seen.kinds.entry(dns.kind).or_default() += 1;
        if seen.times.len() < MAX_NAMES {
            seen.times.push(m.time);
        }
        // The case of letters is kept: tunnels use it, and a question that is asked
        // again only with other capitals would otherwise count as the same one.
        let sub = &dns.name[..split];
        if seen.names.len() < MAX_NAMES && seen.names.insert(sub.join(&b'.')) {
            let mut bytes = 0;
            for &c in sub.iter().flatten() {
                bytes += 1;
                seen.digits += u64::from(c.is_ascii_digit());
                seen.foreign += u64::from(!c.is_ascii_alphanumeric() && c != b'-' && c != b'_');
            }
            seen.name_bytes += bytes;
            seen.with_uuid += u64::from(sub.iter().any(|l| is_uuid(l)));
            let full = dns.name.join(&b'.');
            if full.len() > seen.longest.len() {
                seen.longest = full;
            }
        }
    }

    /// All pairs with enough names to judge, the most suspicious first.
    pub fn finish(self) -> Vec<Finding> {
        let mut out: Vec<Finding> =
            self.pairs.into_iter().filter(|(_, s)| s.names.len() >= MIN_NAMES).map(|((client, domain), s)| judge(client, &domain, s)).collect();
        out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.domain.cmp(&b.domain)).then_with(|| a.client.cmp(&b.client)));
        out
    }
}

/// 0 at `low` and below, 1 at `high` and above.
fn ramp(value: f64, low: f64, high: f64) -> f64 {
    ((value - low) / (high - low)).clamp(0.0, 1.0)
}

fn judge(client: IpAddr, domain: &[u8], s: Seen) -> Finding {
    let names = s.names.len();
    let mean_name = s.name_bytes as f64 / names as f64;
    let mean_answer = s.answer_bytes as f64 / s.answers.max(1) as f64;
    let fresh = names as f64 / s.queries as f64;
    let share = |n: u64| n as f64 / s.name_bytes.max(1) as f64;
    let unusual: u64 = s.kinds.iter().filter(|(k, _)| !matches!(k, 1 | 2 | 6 | 12 | 28 | 43 | 48 | 64 | 65)).map(|(_, n)| n).sum();
    let unusual_share = unusual as f64 / s.queries as f64;
    let total = (s.name_bytes + s.answer_bytes) as f64;

    let up = ramp(mean_name, 12.0, 45.0);
    let down = ramp(mean_answer, 150.0, 500.0);
    let room = up.max(down);

    let mut times = s.times;
    times.sort_by(f64::total_cmp);
    let seconds = times.last().zip(times.first()).map_or(0.0, |(b, a)| b - a);
    let steady = steady_interval(&times);

    let mut reasons = Vec::new();
    let mut add = |out_of: u32, part: f64, text: String| {
        reasons.push(Reason { points: (f64::from(out_of) * part).round() as u32, out_of, text });
    };
    add(20, ramp(fresh, 0.6, 0.95), format!("{names} different names in {} questions", s.queries));
    add(
        30,
        room,
        if up >= down { format!("{mean_name:.0} bytes in front of the domain on average") } else { format!("{mean_answer:.0} bytes in an answer on average") },
    );
    add(
        15,
        ramp(share(s.digits), 0.08, 0.2).max(ramp(share(s.foreign), 0.0, 0.05)),
        format!("{:.0}% digits and {:.0}% characters that names do not have", share(s.digits) * 100.0, share(s.foreign) * 100.0),
    );
    add(20, ramp((total.max(1.0) / 1000.0).log2(), 0.0, 5.0), format!("{} bytes carried in names and answers", total as u64));
    add(15, ramp(unusual_share, 0.1, 0.6), format!("{:.0}% of the questions are for types such as TXT, NULL or MX", unusual_share * 100.0));

    let mut score: u32 = reasons.iter().map(|r| r.points).sum();
    let uuids = s.with_uuid * 10 >= names as u64 * 9;
    if uuids {
        score = score.min(TUNNEL - 1);
    }
    if s.name_bytes + s.answer_bytes < MIN_BYTES {
        score = score.min(SUSPICIOUS - 5);
    }
    // Without room there is no tunnel, however odd the rest looks. Block lists are asked
    // for thousands of different names full of digits, ten bytes each.
    if room < 0.25 {
        score = score.min(SUSPICIOUS - 10);
        // The one exception: an open tunnel with nothing to carry keeps knocking. Names
        // made of digits are left out: a script that checks addresses against a block
        // list has the same rhythm.
        let mostly_words = share(s.digits) < 0.5;
        if let Some(every) = steady.filter(|_| fresh >= 0.95 && mostly_words) {
            score = SUSPICIOUS + 10;
            reasons.push(Reason {
                points: score,
                out_of: 0,
                text: format!("a new name exactly every {every:.1} seconds, like the sign of life of an idle tunnel"),
            });
        }
    }

    let mut kinds: Vec<(String, u64)> = s.kinds.iter().map(|(k, n)| (kind_name(*k), *n)).collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let domain = String::from_utf8_lossy(domain).into_owned();
    Finding {
        client,
        score,
        reasons,
        known: known_service(&domain),
        uuids,
        domain,
        queries: s.queries,
        names,
        seconds,
        sent: s.name_bytes,
        received: s.answer_bytes,
        kinds,
        example: s.longest,
    }
}

fn is_uuid(label: &[u8]) -> bool {
    label.len() == 36 && label.iter().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

/// The usual pause between questions, if nearly all pauses are that long.
fn steady_interval(times: &[f64]) -> Option<f64> {
    let mut gaps: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    if gaps.len() + 1 < MIN_NAMES {
        return None;
    }
    gaps.sort_by(f64::total_cmp);
    let middle = gaps[gaps.len() / 2];
    let near = gaps.iter().filter(|g| (*g - middle).abs() <= middle * 0.05).count();
    (middle >= 0.5 && near * 10 >= gaps.len() * 9).then_some(middle)
}

/// Where the part begins that somebody registered: example.com, example.com.tr.
///
/// The exact answer is the Public Suffix List with thousands of entries. The rule used
/// here covers the common shape; if it is wrong, a domain is judged as a whole or
/// one label too finely, and a tunnel shows either way.
fn registered(labels: &[Vec<u8>]) -> Option<usize> {
    let n = labels.len();
    if n < 3 || labels[n - 1] == b"arpa" || labels[n - 1] == b"local" {
        return None;
    }
    let second_level = labels[n - 1].len() == 2
        && matches!(
            labels[n - 2].as_slice(),
            b"com"
                | b"co"
                | b"net"
                | b"org"
                | b"gov"
                | b"edu"
                | b"ac"
                | b"gen"
                | b"web"
                | b"bel"
                | b"k12"
                | b"or"
                | b"ne"
                | b"go"
                | b"gob"
                | b"mil"
                | b"info"
                | b"biz"
        );
    let keep = if second_level { 3 } else { 2 };
    (n > keep).then(|| n - keep)
}

/// Services that put data into names on purpose. They are named, not hidden: nobody
/// but the owner can receive questions for these domains, but the reader decides.
fn known_service(domain: &str) -> Option<&'static str> {
    Some(match domain {
        "spamhaus.org" | "spamhaus.net" | "barracudacentral.org" | "sorbs.net" | "spamcop.net" | "surbl.org" | "uribl.com" | "dnswl.org" => "mail block list",
        "sophosxl.net" | "mcafee.com" | "avqs.mcafee.com" | "avts.mcafee.com" | "e5.sk" | "kaspersky-labs.com" | "trendmicro.com" | "cymru.com" => {
            "antivirus or reputation lookups"
        }
        "akamaihd.net" | "akamaiedge.net" | "akadns.net" | "cloudfront.net" | "googlevideo.com" | "fastly.net" => "content delivery network",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(name: &str) -> Option<String> {
        let labels: Vec<Vec<u8>> = name.split('.').map(|l| l.as_bytes().to_vec()).collect();
        registered(&labels).map(|n| String::from_utf8(labels[n..].join(&b'.')).unwrap())
    }

    #[test]
    fn registered_domains() {
        assert_eq!(at("www.example.com").as_deref(), Some("example.com"));
        assert_eq!(at("a.b.c.example.com").as_deref(), Some("example.com"));
        assert_eq!(at("www.example.com.tr").as_deref(), Some("example.com.tr"));
        assert_eq!(at("www.example.co.uk").as_deref(), Some("example.co.uk"));
        assert_eq!(at("x.t.co").as_deref(), Some("t.co"));
        assert_eq!(at("example.com"), None);
        assert_eq!(at("example.com.tr"), None);
        assert_eq!(at("1.0.0.127.in-addr.arpa"), None);
    }

    #[test]
    fn steady() {
        let every_four: Vec<f64> = (0..30).map(|i| f64::from(i) * 4.0 + f64::from(i % 3) * 0.02).collect();
        assert!((steady_interval(&every_four).unwrap() - 4.0).abs() < 0.1);
        let person: Vec<f64> = (0..30).map(|i| f64::from(i * i) * 0.7).collect();
        assert_eq!(steady_interval(&person), None);
        let burst: Vec<f64> = (0..30).map(|i| f64::from(i) * 0.01).collect();
        assert_eq!(steady_interval(&burst), None);
        assert_eq!(steady_interval(&[1.0, 2.0]), None);
    }
}
