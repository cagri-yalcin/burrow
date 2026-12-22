//! Reads pcap and pcapng files and hands out the DNS messages in them.
//!
//! A capture holds whatever somebody sent, so every length in it is a claim that has
//! to be checked. All reads go through `Bytes`, which returns `None` past the end.

use std::fmt;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// No packet that belongs in a capture is larger.
const MAX_PACKET: usize = 1 << 18;
const MAX_BLOCK: usize = 1 << 24;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Format(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Format(what) => write!(f, "{what}"),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// One DNS message and who sent it to whom.
pub struct Message<'a> {
    /// Seconds since 1970.
    pub time: f64,
    pub source: IpAddr,
    pub target: IpAddr,
    /// Sent to port 53, so it is a question.
    pub to_server: bool,
    pub data: &'a [u8],
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Totals {
    pub packets: u64,
    pub messages: u64,
    /// The file ends in the middle of a packet, as when a recording is stopped hard.
    pub cut_short: bool,
}

#[derive(Clone, Copy)]
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn u8(self, at: usize) -> Option<u8> {
        self.0.get(at).copied()
    }
    fn be16(self, at: usize) -> Option<u16> {
        Some(u16::from_be_bytes(self.0.get(at..at.checked_add(2)?)?.try_into().ok()?))
    }
    fn u32(self, at: usize, big: bool) -> Option<u32> {
        let b: [u8; 4] = self.0.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }
    fn u16(self, at: usize, big: bool) -> Option<u16> {
        self.be16(at).map(|v| if big { v } else { v.swap_bytes() })
    }
    fn from(self, at: usize) -> Option<Bytes<'a>> {
        self.0.get(at..).map(Bytes)
    }
    fn take(self, at: usize, len: usize) -> Option<&'a [u8]> {
        self.0.get(at..at.checked_add(len)?)
    }
}

/// Fills the buffer, or says how much there was.
fn fill(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buffer.len() {
        match input.read(&mut buffer[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Calls `each` for every DNS message in the capture.
pub fn read(mut input: impl Read, mut each: impl FnMut(Message<'_>)) -> Result<Totals, Error> {
    let mut magic = [0; 4];
    if fill(&mut input, &mut magic)? < 4 {
        return Err(Error::Format("not a capture: the file is empty or too short"));
    }
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => classic(input, false, 1e-6, &mut each),
        [0xa1, 0xb2, 0xc3, 0xd4] => classic(input, true, 1e-6, &mut each),
        [0x4d, 0x3c, 0xb2, 0xa1] => classic(input, false, 1e-9, &mut each),
        [0xa1, 0xb2, 0x3c, 0x4d] => classic(input, true, 1e-9, &mut each),
        [0x0a, 0x0d, 0x0d, 0x0a] => next_generation(input, &mut each),
        [0x1f, 0x8b, ..] => Err(Error::Format("this file is compressed; unpack it with gunzip first")),
        _ => Err(Error::Format("not a pcap or pcapng capture")),
    }
}

fn classic(mut input: impl Read, big: bool, unit: f64, each: &mut impl FnMut(Message<'_>)) -> Result<Totals, Error> {
    let mut header = [0; 20];
    if fill(&mut input, &mut header)? < 20 {
        return Err(Error::Format("the capture ends inside its header"));
    }
    let link = Bytes(&header).u32(16, big).unwrap_or(0) & 0xffff;
    if !known_link(link) {
        return Err(Error::Format("this kind of network recording is not supported"));
    }
    let mut totals = Totals::default();
    let mut head = [0; 16];
    let mut packet = Vec::new();
    loop {
        match fill(&mut input, &mut head)? {
            0 => return Ok(totals),
            16 => {}
            _ => {
                totals.cut_short = true;
                return Ok(totals);
            }
        }
        let field = |at| Bytes(&head).u32(at, big).unwrap_or(0);
        let length = field(8) as usize;
        if length > MAX_PACKET {
            return Err(Error::Format("the capture is damaged: a packet claims an impossible size"));
        }
        packet.resize(length, 0);
        if fill(&mut input, &mut packet)? < length {
            totals.cut_short = true;
            return Ok(totals);
        }
        let time = f64::from(field(0)) + f64::from(field(4)) * unit;
        deliver(link, time, &packet, &mut totals, each);
    }
}

fn next_generation(mut input: impl Read, each: &mut impl FnMut(Message<'_>)) -> Result<Totals, Error> {
    const DAMAGED: Error = Error::Format("the capture is damaged: a block claims an impossible size");
    const SECTION: u32 = 0x0a0d_0d0a;
    let mut totals = Totals::default();
    let mut big = false;
    // Link type and length of one tick, per interface of the section.
    let mut interfaces: Vec<(u32, f64)> = Vec::new();
    let mut kind = SECTION; // its four bytes are already read
    let mut body = Vec::new();
    loop {
        let mut raw = [0; 4];
        if fill(&mut input, &mut raw)? < 4 {
            totals.cut_short = true;
            return Ok(totals);
        }
        let mut already = 8;
        body.clear();
        if kind == SECTION {
            let mut order = [0; 4];
            if fill(&mut input, &mut order)? < 4 {
                totals.cut_short = true;
                return Ok(totals);
            }
            big = match order {
                [0x1a, 0x2b, 0x3c, 0x4d] => true,
                [0x4d, 0x3c, 0x2b, 0x1a] => false,
                _ => return Err(Error::Format("the capture is damaged: unknown byte order")),
            };
            already = 12;
            interfaces.clear();
        }
        let length = Bytes(&raw).u32(0, big).unwrap_or(0) as usize;
        if length < already + 4 || length > MAX_BLOCK || length % 4 != 0 {
            return Err(DAMAGED);
        }
        body.resize(length - already, 0);
        if fill(&mut input, &mut body)? < body.len() {
            totals.cut_short = true;
            return Ok(totals);
        }
        let b = Bytes(&body[..body.len() - 4]); // the length is repeated at the end
        match kind {
            1 => {
                let link = b.u16(0, big).ok_or(DAMAGED)?;
                interfaces.push((u32::from(link), tick(b, big)));
            }
            6 => {
                // enhanced packet: interface, time (two halves), captured length, original length
                let part = |at| b.u32(at, big).ok_or(DAMAGED);
                let packet = b.take(20, part(12)? as usize).ok_or(DAMAGED)?;
                let ticks = u64::from(part(4)?) << 32 | u64::from(part(8)?);
                if let Some(&(link, unit)) = interfaces.get(part(0)? as usize) {
                    deliver(link, ticks as f64 * unit, packet, &mut totals, each);
                }
            }
            3 => {
                // simple packet: no time and no interface number, only the original length
                let original = b.u32(0, big).ok_or(DAMAGED)? as usize;
                if let (Some(&(link, _)), Some(rest)) = (interfaces.first(), b.from(4)) {
                    deliver(link, 0.0, &rest.0[..original.min(rest.0.len())], &mut totals, each);
                }
            }
            _ => {}
        }
        let mut next = [0; 4];
        match fill(&mut input, &mut next)? {
            0 => return Ok(totals),
            4 => kind = if next == [0x0a, 0x0d, 0x0d, 0x0a] { SECTION } else { Bytes(&next).u32(0, big).unwrap_or(0) },
            _ => {
                totals.cut_short = true;
                return Ok(totals);
            }
        }
    }
}

/// The if_tsresol option of an interface block; microseconds if it is missing.
fn tick(b: Bytes<'_>, big: bool) -> f64 {
    let mut at = 8;
    while let (Some(code), Some(length)) = (b.u16(at, big), b.u16(at + 2, big)) {
        if code == 9 {
            if let Some(v) = b.u8(at + 4) {
                let power = i32::from(v & 0x7f);
                return if v & 0x80 == 0 { 10f64.powi(-power) } else { 2f64.powi(-power) };
            }
        }
        if code == 0 {
            break;
        }
        at += 4 + usize::from(length).div_ceil(4) * 4;
    }
    1e-6
}

fn known_link(link: u32) -> bool {
    matches!(link, 0 | 1 | 12 | 14 | 101 | 108 | 113 | 228 | 229 | 276)
}

fn deliver(link: u32, time: f64, packet: &[u8], totals: &mut Totals, each: &mut impl FnMut(Message<'_>)) {
    totals.packets += 1;
    let _ = decode(link, time, packet, &mut |m| {
        totals.messages += 1;
        each(m);
    });
}

fn decode(link: u32, time: f64, packet: &[u8], each: &mut impl FnMut(Message<'_>)) -> Option<()> {
    let p = Bytes(packet);
    let ip = match link {
        0 | 108 => p.from(4)?, // loopback of BSD and macOS
        1 => {
            let mut at = 12;
            while matches!(p.be16(at)?, 0x8100 | 0x88a8) {
                at += 4; // VLAN tag
            }
            matches!(p.be16(at)?, 0x0800 | 0x86dd).then(|| p.from(at + 2))??
        }
        113 => p.from(16)?, // "any" interface of Linux
        276 => p.from(20)?,
        _ => p,
    };
    let (source, target, protocol, segment): (IpAddr, IpAddr, u8, Bytes<'_>) = match ip.u8(0)? >> 4 {
        4 => {
            let header = usize::from(ip.u8(0)? & 15) * 4;
            // A later piece of a split packet has no port numbers, only bytes that look like some.
            if header < 20 || ip.be16(6)? & 0x1fff != 0 {
                return None;
            }
            let total = usize::from(ip.be16(2)?);
            // Zero: filled in later by the network card (segmentation offload).
            let end = if total == 0 { ip.0.len() } else { total.min(ip.0.len()) };
            let a = |at| -> Option<IpAddr> { Some(Ipv4Addr::from(<[u8; 4]>::try_from(ip.take(at, 4)?).ok()?).into()) };
            (a(12)?, a(16)?, ip.u8(9)?, Bytes(ip.0.get(header..end)?))
        }
        6 => {
            let end = (40 + usize::from(ip.be16(4)?)).min(ip.0.len());
            let a = |at| -> Option<IpAddr> { Some(Ipv6Addr::from(<[u8; 16]>::try_from(ip.take(at, 16)?).ok()?).into()) };
            let (mut next, mut at) = (ip.u8(6)?, 40);
            while matches!(next, 0 | 43 | 60) {
                next = ip.u8(at)?; // extension headers
                at += (usize::from(ip.u8(at + 1)?) + 1) * 8;
            }
            (a(8)?, a(24)?, next, Bytes(ip.0.get(at..end)?))
        }
        _ => return None,
    };
    let (from, to) = (segment.be16(0)?, segment.be16(2)?);
    if from != 53 && to != 53 {
        return None;
    }
    let mut send = |data| each(Message { time, source, target, to_server: to == 53, data });
    match protocol {
        17 => send(segment.from(8)?.0),
        6 => {
            // Over TCP every message has its length in front. Messages that are split
            // over several segments are left out; see the README.
            let mut rest = segment.from(usize::from(segment.u8(12)? >> 4) * 4)?;
            while let Some(length) = rest.be16(0) {
                send(rest.take(2, usize::from(length))?);
                rest = rest.from(2 + usize::from(length))?;
            }
        }
        _ => {}
    }
    Some(())
}
