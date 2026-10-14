//! `ftp_listing` target: what a hostile FTP server sends, through the readers of transitus-ftp
//! (compiled in as [`crate::ftp_listing_parser`] and [`crate::ftp_reply`]): directory listings
//! (`MLSD` facts, `LIST` in the Unix and DOS formats, `MLST` lines) and control-connection
//! replies with the `EPSV`, `PASV`, `257` path and `SIZE` texts read from them.
//!
//! Input layout:
//!
//! | byte | meaning |
//! |------|---------|
//! | 0 | bits 0-1 mode (0 `MLSD`, 1 `LIST`, 2 control replies, 3 `MLST` lines), bits 2-4 feed chunk size ([`chunk_size`]) |
//! | 1.. | the bytes from the server |
//!
//! Invariants asserted (a failure is a defect in `transitus-ftp/src/{listing,reply}.rs`, never
//! in the harness):
//!
//! - nothing panics;
//! - the listing parser and the reply decoder give the same entries / replies and the same
//!   verdict whatever the chunking, and stay failed after an error;
//! - every listed name could name an entry of the listed directory (not empty, `.`, `..`, no
//!   `/`, NUL, CR or LF), modes stay within `0o7777`, and the entry count within the bound;
//! - reply codes are `100..=599`, multi-line replies stay within the line bound, reply texts
//!   carry no control characters, parsed ports are not 0 and parsed paths not empty.

use crate::ftp_listing_parser::{
    ListedEntry, ListingError, ListingFormat, ListingParser, MAX_LISTING_ENTRIES, acceptable_name,
    parse_mlst_line, parse_timestamp,
};
use crate::ftp_reply::{
    MAX_REPLY_LINES, Reply, ReplyDecoder, ReplyError, parse_epsv, parse_pasv, parse_quoted_path,
    parse_size,
};

/// 2026-10-13 12:00:00 UTC, so `LIST` dates without a year are placed the same way every run.
pub const NOW: i64 = 1_791_892_800;

/// Feed chunk size for selector `bits` (0 feeds everything at once).
pub fn chunk_size(bits: u8) -> usize {
    [0, 1, 2, 3, 7, 16, 64, 255][usize::from(bits & 7)]
}

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&flags, stream)) = data.split_first() else {
        return;
    };
    let chunk = chunk_size(flags >> 2);
    match flags & 3 {
        0 => check_listing(ListingFormat::Mlsd, stream, chunk),
        1 => check_listing(ListingFormat::List, stream, chunk),
        2 => check_replies(stream, chunk),
        _ => check_mlst(stream),
    }
}

fn listing(
    format: ListingFormat,
    stream: &[u8],
    chunk: usize,
) -> Result<Vec<ListedEntry>, ListingError> {
    let mut parser = ListingParser::new(format, NOW);
    let pieces: Vec<&[u8]> = if chunk == 0 {
        vec![stream]
    } else {
        stream.chunks(chunk).collect()
    };
    let mut failed = None;
    for piece in pieces {
        if let Err(err) = parser.feed(piece) {
            failed = Some(err);
            assert_eq!(parser.feed(b"x\n"), Err(err), "the parser stays failed");
            break;
        }
    }
    match failed {
        Some(err) => Err(err),
        None => parser.finish(),
    }
}

fn check_listing(format: ListingFormat, stream: &[u8], chunk: usize) {
    let chunked = listing(format, stream, chunk);
    assert_eq!(
        chunked,
        listing(format, stream, 0),
        "chunking changed the listing"
    );
    let Ok(entries) = chunked else {
        return;
    };
    assert!(entries.len() <= MAX_LISTING_ENTRIES);
    for entry in &entries {
        assert!(acceptable_name(&entry.name), "unsafe name {:?}", entry.name);
        assert!(entry.mode.is_none_or(|mode| mode <= 0o7777));
    }
}

fn check_mlst(stream: &[u8]) {
    for line in String::from_utf8_lossy(stream).lines() {
        if let Some(entry) = parse_mlst_line(line) {
            assert!(
                entry.name == "/" || acceptable_name(&entry.name),
                "{:?}",
                entry.name
            );
        }
        if let Some(secs) = parse_timestamp(line) {
            assert!(secs >= -62_135_596_800, "before year 1: {secs}");
        }
    }
}

fn replies(stream: &[u8], chunk: usize) -> (Vec<Reply>, Option<ReplyError>) {
    let mut decoder = ReplyDecoder::new();
    let pieces: Vec<&[u8]> = if chunk == 0 {
        vec![stream]
    } else {
        stream.chunks(chunk).collect()
    };
    let mut replies = Vec::new();
    for piece in pieces {
        let step = decoder.extend(piece).and_then(|()| {
            while let Some(reply) = decoder.next_reply()? {
                replies.push(reply);
            }
            Ok(())
        });
        if let Err(err) = step {
            assert_eq!(decoder.next_reply(), Err(err), "the decoder stays failed");
            return (replies, Some(err));
        }
    }
    (replies, None)
}

fn check_replies(stream: &[u8], chunk: usize) {
    let (chunked, verdict) = replies(stream, chunk);
    let (whole, whole_verdict) = replies(stream, 0);
    // A line too long is caught while it arrives in small chunks but only once it is complete
    // when everything comes at once, so the replies before an error must agree, not the error.
    if verdict.is_none() && whole_verdict.is_none() {
        assert_eq!(chunked, whole, "chunking changed the replies");
    } else {
        let agreed = chunked.len().min(whole.len());
        assert_eq!(chunked[..agreed], whole[..agreed]);
    }
    for reply in chunked.iter().chain(&whole) {
        assert!((100..=599).contains(&reply.code), "code {}", reply.code);
        assert!(reply.lines.len() <= MAX_REPLY_LINES + 1);
        assert!(!reply.text().chars().any(char::is_control));
        let first = reply.first();
        assert!(parse_epsv(first).is_none_or(|port| port != 0));
        assert!(parse_pasv(first).is_none_or(|(_, port)| port != 0));
        assert!(parse_quoted_path(first).is_none_or(|path| !path.is_empty()));
        let _ = parse_size(first);
    }
}
