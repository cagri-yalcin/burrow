//! Command line of burrow.

use burrow::capture::{self, Totals};
use burrow::detect::Detector;
use burrow::report;
use std::fs::File;
use std::io::{self, BufReader, IsTerminal, Read, Write};
use std::process::ExitCode;

const USAGE: &str = "burrow: finds data hidden in DNS lookups in a network capture

usage: burrow [options] FILE ...      pcap or pcapng; - reads from a pipe

  --all            list ordinary domains with their score too
  --json           everything, as JSON
  --fail-on SCORE  exit 1 if a domain reaches this score (1 to 100)
  -h, --help
  --version

exit codes: 0 done, 1 --fail-on matched, 2 the capture could not be read
Several files are read as one recording.
";

struct Options {
    all: bool,
    json: bool,
    fail_on: Option<u32>,
    files: Vec<String>,
}

fn options(args: impl Iterator<Item = String>) -> Result<Option<Options>, String> {
    let mut o = Options { all: false, json: false, fail_on: None, files: Vec::new() };
    let mut args = args.peekable();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--all" => o.all = true,
            "--json" => o.json = true,
            "--fail-on" => {
                let value = args.next().and_then(|v| v.parse().ok()).filter(|v| (1..=100).contains(v));
                o.fail_on = Some(value.ok_or("--fail-on needs a number from 1 to 100")?);
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "--version" => {
                println!("burrow {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ if a.starts_with('-') && a != "-" => return Err(format!("unknown option {}", report::printable(a.as_bytes()))),
            _ => o.files.push(a),
        }
    }
    if o.files.is_empty() {
        Err("no capture given (try --help)".into())
    } else {
        Ok(Some(o))
    }
}

fn run() -> Result<ExitCode, String> {
    let Some(o) = options(std::env::args().skip(1))? else { return Ok(ExitCode::SUCCESS) };
    let mut detector = Detector::default();
    let mut totals = Totals::default();
    for file in &o.files {
        let problem = |e: String| format!("{}: {e}", report::printable(file.as_bytes()));
        let input: Box<dyn Read> = if file == "-" { Box::new(io::stdin().lock()) } else { Box::new(File::open(file).map_err(|e| problem(e.to_string()))?) };
        let t = capture::read(BufReader::with_capacity(1 << 16, input), |m| detector.add(&m)).map_err(|e| problem(e.to_string()))?;
        totals.packets += t.packets;
        totals.messages += t.messages;
        totals.cut_short |= t.cut_short;
    }
    if detector.full {
        eprintln!("burrow: more clients and domains than fit into memory; the later ones were left out");
    }
    let findings = detector.finish();
    let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let text = if o.json { report::json(&findings, &totals) } else { report::text(&findings, &totals, o.all, color) };
    // A closed pipe (burrow ... | head) is not worth a complaint.
    let _ = io::stdout().write_all(text.as_bytes());
    let worst = findings.first().map_or(0, |f| f.score);
    Ok(ExitCode::from(u8::from(o.fail_on.is_some_and(|limit| worst >= limit))))
}

fn main() -> ExitCode {
    run().unwrap_or_else(|message| {
        eprintln!("burrow: {message}");
        ExitCode::from(2)
    })
}
