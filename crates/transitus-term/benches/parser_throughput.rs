//! Raw VT parser throughput: `TermParser::feed` over a 100 MiB (104.9 MB) synthetic host
//! stream on a 24x80 window with the default scrollback limits (10 000 lines, so eviction
//! is part of the cost). Reported as MB/s (decimal). No pass/fail threshold; compare runs
//! taken back to back on the same host.
//!
//! Streams (each built from a 1 MiB block repeated 100 times):
//! - `mixed`: log lines, 16 / 256 / true-color SGR, cursor addressing with erase and
//!   insert, OSC titles, tabs, DEC line drawing, CJK and emoji, and lines longer than the
//!   window.
//! - `plain_ascii`: printable ASCII lines with CR LF only (no escape sequences).
//!
//! Printable ASCII is queued in a `PlainRun` and written to the cursor row in one go (see
//! the parser's "Plain text runs" docs), scrolled rows reuse their allocation and the
//! evicted history row's, grapheme segmentation is skipped between characters that cannot
//! cluster, and the `AttrTable` checks its last four values before hashing.
//!
//! `parser_costly` feeds one 64 KiB chunk of sequences whose cost is out of proportion
//! to their size on a 50x200 window: REP (`X` + `CSI 65535 b`), REP in insert mode with a
//! wide character, DECALN and combining marks. REP stops at the end of the line, DECALN
//! copies one row, clusters stop at `MAX_CLUSTER_BYTES`, and each `feed` call returns after
//! `FEED_WORK_BUDGET`, so the chunk is spread over many calls of a few milliseconds each
//! instead of one call that blocks the UI thread.

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Duration;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use transitus_term::gate::DenyAll;
use transitus_term::grid::Grid;
use transitus_term::parser::TermParser;
use transitus_term::reply::NullReply;
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};

const BLOCK_BYTES: usize = 1 << 20;
const BLOCKS: usize = 100;

/// One line of the `mixed` stream; `i % 12` picks the flavour.
fn mixed_line(i: usize, out: &mut String) {
    let n = i as u32;
    let written = match i % 12 {
        0 => write!(
            out,
            "{i:08} INFO  request handled path=/api/v1/items/{} status=200 bytes={} ms={}\r\n",
            i % 977,
            i % 65_536,
            i % 311
        ),
        1 => write!(
            out,
            "\x1b[1;31mERROR\x1b[0m {i:08} \x1b[33mtimeout\x1b[39m talking to \x1b[4m10.0.{}.{}\x1b[24m retry={}\r\n",
            i % 250,
            (i / 7) % 250,
            i % 5
        ),
        2 => write!(
            out,
            "\x1b[38;5;{}mindexed\x1b[0m \x1b[48;5;{}m bg \x1b[0m \x1b[38;2;{};{};{}mtruecolor gradient\x1b[0m\r\n",
            n % 256,
            (n / 3) % 256,
            n % 256,
            (n / 5) % 256,
            (n / 11) % 256
        ),
        3 => write!(
            out,
            "\x1b[{};{}Hcursor jump {i}\x1b[K\x1b[2Kredraw\x1b[10@\x1b[3P\x1b[?25l\x1b[?25h\r\n",
            1 + i % 24,
            1 + (i * 7) % 80
        ),
        4 => write!(
            out,
            "\x1b]0;user@host{}: ~/src\x07-rw-r--r--  1 user user {:>8} Sep 28 12:{:02} file_{i}.rs\r\n",
            i % 8,
            i % 1_000_000,
            i % 60
        ),
        5 => write!(
            out,
            "\u{4e2d}\u{6587}\u{5b57}\u{7b26} \u{65e5}\u{672c}\u{8a9e} \u{d55c}\u{ad6d}\u{c5b4} \u{1f600} e\u{301} \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467} {i}\r\n"
        ),
        6 => write!(out, "name\tvalue\tunit\t{i}\t{}\r\n", i % 99),
        7 => write!(
            out,
            "\x1b(0lqqqqqqqqqqqk\x1b(B \x1b(0x\x1b(B {i:>6} \x1b(0x\x1b(B \x1b(0mqqqqqqqqqqqj\x1b(B\r\n"
        ),
        8 => write!(
            out,
            "{i} {}\r\n",
            "the quick brown fox jumps over the lazy dog ".repeat(7)
        ),
        9 => write!(
            out,
            "\x1b[2K\r{i:08} progress [{:<40}] {}%\r",
            "#".repeat(i % 40),
            i % 100
        ),
        10 => write!(
            out,
            "\x1b[1m\x1b[7m status \x1b[0m \x1b[s\x1b[1;1H\x1b[0K{i}\x1b[u\x1b[2J\x1b[H\r\n"
        ),
        _ => write!(
            out,
            "plain text line {i} with nothing special about it at all\r\n"
        ),
    };
    written.expect("writing to a String cannot fail");
}

fn plain_line(i: usize, out: &mut String) {
    write!(
        out,
        "{i:08} the quick brown fox jumps over the lazy dog {} 0123456789\r\n",
        i % 9973
    )
    .expect("writing to a String cannot fail");
}

/// Builds `BLOCKS` copies of a block of about [`BLOCK_BYTES`] built from `line`.
fn stream(line: fn(usize, &mut String)) -> Vec<u8> {
    let mut block = String::with_capacity(BLOCK_BYTES + 512);
    let mut i = 0;
    while block.len() < BLOCK_BYTES {
        line(i, &mut block);
        i += 1;
    }
    let mut data = Vec::with_capacity(block.len() * BLOCKS);
    for _ in 0..BLOCKS {
        data.extend_from_slice(block.as_bytes());
    }
    data
}

fn new_parser() -> TermParser {
    sized_parser(24, 80)
}

fn sized_parser(rows: usize, cols: usize) -> TermParser {
    TermParser::new(
        Grid::new(rows, cols),
        Scrollback::new(ScrollbackConfig::default()),
        Box::new(DenyAll),
        Box::new(NullReply),
    )
}

fn feed_all(parser: &mut TermParser, data: &[u8]) {
    let mut rest = data;
    while !rest.is_empty() {
        rest = &rest[parser.feed(rest)..];
    }
}

fn bench_parser(c: &mut Criterion) {
    let mut group = c.benchmark_group("parser");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(8));
    for (name, line) in [
        ("mixed_100mib", mixed_line as fn(usize, &mut String)),
        ("plain_ascii_100mib", plain_line),
    ] {
        let data = stream(line);
        group.throughput(Throughput::BytesDecimal(data.len() as u64));
        group.bench_function(name, |b| {
            b.iter_batched(
                new_parser,
                |mut parser| {
                    feed_all(&mut parser, black_box(&data));
                    parser
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

/// 64 KiB of `unit` after `prefix`: one pump chunk of a hostile or broken host.
fn costly(prefix: &[u8], unit: &[u8]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    while out.len() + unit.len() <= 64 * 1024 {
        out.extend_from_slice(unit);
    }
    out
}

/// One 64 KiB chunk of sequences that cost far more than their size, fed to completion on a
/// 50x200 window (see the module docs for numbers before and after the work budget).
fn bench_costly(c: &mut Criterion) {
    let mut group = c.benchmark_group("parser_costly");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(4));
    for (name, data) in [
        ("rep_64kib", costly(b"X", b"\x1b[65535b")),
        (
            "rep_irm_wide_64kib",
            costly("\x1b[4h\u{4e2d}".as_bytes(), b"\x1b[65535b"),
        ),
        ("decaln_64kib", costly(b"", b"\x1b#8")),
        ("combining_64kib", costly(b"e", "\u{301}".as_bytes())),
    ] {
        group.throughput(Throughput::BytesDecimal(data.len() as u64));
        group.bench_function(name, |b| {
            b.iter_batched(
                || sized_parser(50, 200),
                |mut parser| {
                    feed_all(&mut parser, black_box(&data));
                    parser
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_parser, bench_costly);
criterion_main!(benches);
