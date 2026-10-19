//! Sans-IO decoder for what a remote `scp -f` sends a downloading client (the sink side).
//!
//! [`SinkDecoder::feed`] takes whatever bytes arrived, in any chunking, and turns them into
//! [`SinkEvent`]s. It is the only place that interprets bytes from the server, and it fails
//! closed: the first protocol violation is an error and every later call repeats it.
//!
//! What it enforces, so a caller working from the events cannot forget to:
//!
//! - every line is at most [`MAX_LINE_BYTES`] long and the decoder never buffers more than that;
//!   file data is passed on as it arrives and never accumulated, so no buffer is ever sized from
//!   a length the server sent;
//! - names pass [`validate_name`](super::name::validate_name);
//! - the top-level entry must have the name that was requested (CVE-2019-6111), and nothing may
//!   follow it;
//! - directories only when asked for, at most `max_depth` deep, `max_entries` entries in total,
//!   no file over `max_file_size` and no transfer over `max_total_bytes` (sums are checked);
//! - `E` only closes a directory that was opened, and every file gets exactly the announced
//!   number of bytes followed by a zero status byte.
//!
//! The caller acknowledges each [`SinkEvent`] except [`SinkEvent::Data`] and
//! [`SinkEvent::Warning`] with one `0x00` byte (or stops, to refuse), exactly as the protocol
//! wants it. A `0x01` message between the records inside a requested directory is a warning
//! the server reports about one item: like OpenSSH's own sink, nothing is sent back and reading
//! goes on. In every other place, and for `0x02` anywhere, a message ends the transfer.

use super::MAX_LINE_BYTES;
use super::error::ProtocolError;
use super::name::{display_safe, display_safe_bytes};
use super::record::{Record, Times};

/// Bounds on what a server may make the client do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkLimits {
    /// Largest single file, in bytes (default 8 TiB).
    pub max_file_size: u64,
    /// Largest sum of file sizes (default 16 TiB).
    pub max_total_bytes: u64,
    /// Most files and directories in one transfer (default 100 000).
    pub max_entries: usize,
    /// Deepest directory nesting (default 64).
    pub max_depth: usize,
}

impl Default for SinkLimits {
    fn default() -> Self {
        Self {
            max_file_size: 1 << 43,
            max_total_bytes: 1 << 44,
            max_entries: 100_000,
            max_depth: 64,
        }
    }
}

/// What was asked of the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SinkRequest {
    /// The last component of the requested path: the only name the server may use at the top
    /// level.
    pub top_name: String,
    /// Whether directories (`-r`) were requested.
    pub recursive: bool,
}

/// One decoded step. The caller acknowledges every event except `Data`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SinkEvent {
    /// Times of the next file or directory.
    Times(Times),
    /// A directory starts (`depth` is its nesting level, 1 for the top-level directory).
    Dir {
        mode: u32,
        name: String,
        depth: usize,
    },
    /// A file starts and `size` bytes of [`SinkEvent::Data`] follow. `depth` is the nesting
    /// level of the directory it is in (0 for a top-level file).
    File {
        mode: u32,
        size: u64,
        name: String,
        depth: usize,
    },
    /// A piece of the current file (never empty).
    Data(Vec<u8>),
    /// The current file is complete and its status byte was zero.
    FileEnd,
    /// The current directory ends.
    EndDir,
    /// The server could not read one item of the requested directory and went on to the next.
    /// The text is safe to show.
    Warning(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    /// Waiting for the first byte of a record.
    Idle,
    /// Collecting a control line (the record letter included).
    Control,
    /// Collecting the text of a `0x01`/`0x02` message that ends the transfer.
    Message { fatal: bool },
    /// Collecting the text of a `0x01` message the transfer goes on after.
    Warning,
    /// Inside a file: this many data bytes are still due.
    Data { remaining: u64 },
    /// The data is complete: the status byte is due.
    Status,
}

/// See the [module documentation](self).
#[derive(Debug)]
pub struct SinkDecoder {
    limits: SinkLimits,
    request: SinkRequest,
    state: State,
    line: Vec<u8>,
    depth: usize,
    entries: usize,
    total: u64,
    top_done: bool,
    times_pending: bool,
    failed: Option<ProtocolError>,
}

impl SinkDecoder {
    pub fn new(request: SinkRequest, limits: SinkLimits) -> Self {
        Self {
            limits,
            request,
            state: State::Idle,
            line: Vec::new(),
            depth: 0,
            entries: 0,
            total: 0,
            top_done: false,
            times_pending: false,
            failed: None,
        }
    }

    /// Decodes `data`, appending the events to `out`. On an error the events decoded before it
    /// are still in `out` (the caller handles them first), and the decoder stays failed.
    pub fn feed(&mut self, data: &[u8], out: &mut Vec<SinkEvent>) -> Result<(), ProtocolError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.decode(data, out);
        if let Err(error) = &result {
            self.failed = Some(error.clone());
        }
        result
    }

    /// The server ended the stream. Fine only after the requested entry is complete.
    pub fn finish(&self) -> Result<(), ProtocolError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if self.state == State::Idle && self.top_done {
            Ok(())
        } else {
            Err(ProtocolError::UnexpectedEof)
        }
    }

    /// Whether the requested entry is complete (only end of stream may follow).
    pub fn is_complete(&self) -> bool {
        self.failed.is_none() && self.state == State::Idle && self.top_done
    }

    /// Directory nesting at this point.
    pub fn depth(&self) -> usize {
        self.depth
    }

    fn decode(&mut self, mut data: &[u8], out: &mut Vec<SinkEvent>) -> Result<(), ProtocolError> {
        while !data.is_empty() {
            match self.state {
                State::Idle => {
                    let byte = data[0];
                    data = &data[1..];
                    if self.top_done {
                        return Err(ProtocolError::TrailingData);
                    }
                    self.line.clear();
                    match byte {
                        1 if self.depth > 0 => self.state = State::Warning,
                        1 | 2 => self.state = State::Message { fatal: byte == 2 },
                        b'C' | b'D' | b'E' | b'T' => {
                            self.line.push(byte);
                            self.state = State::Control;
                        }
                        other => return Err(ProtocolError::UnexpectedByte(other)),
                    }
                }
                State::Control | State::Message { .. } | State::Warning => {
                    let end = data.iter().position(|byte| *byte == b'\n');
                    let take = end.unwrap_or(data.len());
                    if self.line.len() + take > MAX_LINE_BYTES {
                        return Err(ProtocolError::LineTooLong);
                    }
                    self.line.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if end.is_some() {
                        data = &data[1..];
                        self.line_complete(out)?;
                    }
                }
                State::Data { remaining } => {
                    let take = remaining.min(data.len() as u64);
                    // `take` is at most `data.len()`, so it fits in usize.
                    let (piece, rest) = data.split_at(take as usize);
                    out.push(SinkEvent::Data(piece.to_vec()));
                    data = rest;
                    self.state = if remaining == take {
                        State::Status
                    } else {
                        State::Data {
                            remaining: remaining - take,
                        }
                    };
                }
                State::Status => {
                    let byte = data[0];
                    data = &data[1..];
                    match byte {
                        0 => {
                            out.push(SinkEvent::FileEnd);
                            self.state = State::Idle;
                            self.top_done |= self.depth == 0;
                        }
                        1 | 2 => {
                            self.line.clear();
                            self.state = State::Message { fatal: byte == 2 };
                        }
                        other => return Err(ProtocolError::BadStatus(other)),
                    }
                }
            }
        }
        Ok(())
    }

    fn line_complete(&mut self, out: &mut Vec<SinkEvent>) -> Result<(), ProtocolError> {
        let state = std::mem::replace(&mut self.state, State::Idle);
        if let State::Message { fatal } = state {
            let text = display_safe_bytes(&self.line);
            return Err(if fatal {
                ProtocolError::RemoteFatal(text)
            } else {
                ProtocolError::RemoteWarning(text)
            });
        }
        if state == State::Warning {
            // Counted as an entry, so a server cannot keep sending them without bound.
            self.entries += 1;
            if self.entries > self.limits.max_entries {
                return Err(ProtocolError::TooManyEntries(self.limits.max_entries));
            }
            out.push(SinkEvent::Warning(display_safe_bytes(&self.line)));
            return Ok(());
        }
        match Record::parse(&self.line)? {
            Record::Times(times) => {
                if self.times_pending {
                    return Err(ProtocolError::DanglingTimes);
                }
                self.times_pending = true;
                out.push(SinkEvent::Times(times));
            }
            Record::File { mode, size, name } => {
                self.times_pending = false;
                self.admit_entry(&name)?;
                if size > self.limits.max_file_size {
                    return Err(ProtocolError::FileTooLarge {
                        size,
                        limit: self.limits.max_file_size,
                    });
                }
                self.total = self
                    .total
                    .checked_add(size)
                    .filter(|total| *total <= self.limits.max_total_bytes)
                    .ok_or(ProtocolError::TotalTooLarge(self.limits.max_total_bytes))?;
                self.state = if size == 0 {
                    State::Status
                } else {
                    State::Data { remaining: size }
                };
                out.push(SinkEvent::File {
                    mode,
                    size,
                    name,
                    depth: self.depth,
                });
            }
            Record::Dir { mode, name } => {
                self.times_pending = false;
                if !self.request.recursive {
                    return Err(ProtocolError::DirectoryNotAllowed);
                }
                if self.depth >= self.limits.max_depth {
                    return Err(ProtocolError::TooDeep(self.limits.max_depth));
                }
                self.admit_entry(&name)?;
                self.depth += 1;
                out.push(SinkEvent::Dir {
                    mode,
                    name,
                    depth: self.depth,
                });
            }
            Record::EndDir => {
                if self.times_pending {
                    return Err(ProtocolError::DanglingTimes);
                }
                if self.depth == 0 {
                    return Err(ProtocolError::UnbalancedEnd);
                }
                self.depth -= 1;
                self.top_done |= self.depth == 0;
                out.push(SinkEvent::EndDir);
            }
        }
        Ok(())
    }

    /// Counts an entry and, at the top level, holds the server to the requested name.
    fn admit_entry(&mut self, name: &str) -> Result<(), ProtocolError> {
        if self.depth == 0 && name != self.request.top_name {
            return Err(ProtocolError::UnexpectedName {
                got: display_safe(name),
                expected: display_safe(&self.request.top_name),
            });
        }
        self.entries += 1;
        if self.entries > self.limits.max_entries {
            return Err(ProtocolError::TooManyEntries(self.limits.max_entries));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::name::NameError;
    use super::*;

    fn request(recursive: bool) -> SinkRequest {
        SinkRequest {
            top_name: "top".into(),
            recursive,
        }
    }

    fn decoder(recursive: bool) -> SinkDecoder {
        SinkDecoder::new(request(recursive), SinkLimits::default())
    }

    /// Feeds everything at once; returns the events and the outcome.
    fn run(decoder: &mut SinkDecoder, data: &[u8]) -> (Vec<SinkEvent>, Result<(), ProtocolError>) {
        let mut out = Vec::new();
        let result = decoder.feed(data, &mut out);
        (out, result)
    }

    fn file_event(size: u64, name: &str, depth: usize) -> SinkEvent {
        SinkEvent::File {
            mode: 0o644,
            size,
            name: name.into(),
            depth,
        }
    }

    #[test]
    fn a_single_file_decodes_into_header_data_and_end() {
        let mut d = decoder(false);
        let (events, result) = run(&mut d, b"C0644 5 top\nhello\0");
        assert_eq!(result, Ok(()));
        assert_eq!(
            events,
            [
                file_event(5, "top", 0),
                SinkEvent::Data(b"hello".to_vec()),
                SinkEvent::FileEnd
            ]
        );
        assert!(d.is_complete());
        assert_eq!(d.finish(), Ok(()));
    }

    #[test]
    fn chunking_does_not_change_the_result() {
        let stream = b"T10 0 20 0\nC0644 11 top\nhello world\0";
        let mut whole = decoder(false);
        let (expected, result) = run(&mut whole, stream);
        assert_eq!(result, Ok(()));
        for size in 1..stream.len() {
            let mut d = decoder(false);
            let mut events = Vec::new();
            for chunk in stream.chunks(size) {
                d.feed(chunk, &mut events).unwrap();
            }
            let mut data = Vec::new();
            let mut merged = Vec::new();
            for event in events {
                match event {
                    SinkEvent::Data(bytes) => data.extend(bytes),
                    other => {
                        if !data.is_empty() {
                            merged.push(SinkEvent::Data(std::mem::take(&mut data)));
                        }
                        merged.push(other);
                    }
                }
            }
            assert_eq!(merged, expected, "chunk size {size}");
            assert_eq!(d.finish(), Ok(()));
        }
    }

    #[test]
    fn sizes_beyond_4_gib_stream_without_buffering() {
        let five_gib = 5u64 * 1024 * 1024 * 1024;
        let mut d = decoder(false);
        let mut out = Vec::new();
        d.feed(format!("C0644 {five_gib} top\n").as_bytes(), &mut out)
            .unwrap();
        assert_eq!(out, [file_event(five_gib, "top", 0)]);
        // The header alone allocated nothing; data is passed on as it arrives.
        let chunk = vec![7u8; 1 << 20];
        let mut passed = 0u64;
        for _ in 0..4 {
            out.clear();
            d.feed(&chunk, &mut out).unwrap();
            for event in &out {
                let SinkEvent::Data(bytes) = event else {
                    panic!("{event:?}")
                };
                passed += bytes.len() as u64;
            }
        }
        assert_eq!(passed, 4 << 20);
        assert!(
            d.line.capacity() <= 2 * MAX_LINE_BYTES,
            "no size-driven buffer"
        );
        assert_eq!(d.finish(), Err(ProtocolError::UnexpectedEof));
    }

    #[test]
    fn a_zero_length_file_needs_only_its_status_byte() {
        let mut d = decoder(false);
        let (events, result) = run(&mut d, b"C0644 0 top\n\0");
        assert_eq!(result, Ok(()));
        assert_eq!(events, [file_event(0, "top", 0), SinkEvent::FileEnd]);
        assert_eq!(d.finish(), Ok(()));
    }

    #[test]
    fn a_directory_tree_decodes_with_depths() {
        let mut d = decoder(true);
        let (events, result) = run(
            &mut d,
            b"T1 0 2 0\nD0755 0 top\nC0644 1 a\nx\0D0700 0 sub\nC0644 0 b\n\0E\nE\n",
        );
        assert_eq!(result, Ok(()));
        assert_eq!(
            events,
            [
                SinkEvent::Times(Times::new(1, 2)),
                SinkEvent::Dir {
                    mode: 0o755,
                    name: "top".into(),
                    depth: 1
                },
                file_event(1, "a", 1),
                SinkEvent::Data(b"x".to_vec()),
                SinkEvent::FileEnd,
                SinkEvent::Dir {
                    mode: 0o700,
                    name: "sub".into(),
                    depth: 2
                },
                file_event(0, "b", 2),
                SinkEvent::FileEnd,
                SinkEvent::EndDir,
                SinkEvent::EndDir,
            ]
        );
        assert!(d.is_complete());
        assert_eq!(d.depth(), 0);
    }

    /// CVE-2019-6111: the server picks other names than the one requested.
    #[test]
    fn a_server_chosen_top_level_name_is_refused() {
        for stream in [
            &b"C0644 1 authorized_keys\nx\0"[..],
            b"D0755 0 .ssh\n",
            b"C0644 1 TOP\nx\0",
        ] {
            let mut d = decoder(true);
            let (events, result) = run(&mut d, stream);
            assert!(
                matches!(result, Err(ProtocolError::UnexpectedName { .. })),
                "{result:?}"
            );
            assert!(events.is_empty());
            assert!(d.finish().is_err(), "the decoder stays failed");
        }
    }

    #[test]
    fn a_second_top_level_entry_is_trailing_data() {
        let mut d = decoder(false);
        let (_, result) = run(&mut d, b"C0644 1 top\nx\0C0644 1 other\nx\0");
        assert_eq!(result, Err(ProtocolError::TrailingData));
        let mut d = decoder(false);
        let (_, result) = run(&mut d, b"C0644 1 top\nx\0\0");
        assert_eq!(result, Err(ProtocolError::TrailingData));
    }

    /// CVE-2018-20685: `.` as a directory name would change the target's own permissions.
    #[test]
    fn dot_and_empty_and_traversal_names_are_refused_at_every_level() {
        for (stream, name_error) in [
            (&b"D0755 0 top\nD0755 0 .\n"[..], NameError::Dot),
            (b"D0755 0 top\nD0755 0 ..\n", NameError::Dot),
            (b"D0755 0 top\nD0755 0 \n", NameError::Empty),
            (b"D0755 0 top\nC0644 1 ../x\n", NameError::Separator),
            (b"D0755 0 top\nC0644 1 /etc/x\n", NameError::Separator),
            (b"D0755 0 top\nC0644 1 a\x1b[0m\n", NameError::Control),
            (b"D0755 0 top\nC0644 1 a\rb\n", NameError::Control),
        ] {
            let mut d = decoder(true);
            let (_, result) = run(&mut d, stream);
            assert_eq!(result, Err(ProtocolError::Name(name_error)), "{stream:?}");
        }
    }

    #[test]
    fn newlines_cannot_be_in_names_because_they_end_the_line() {
        // The name `a` ends at the newline; the byte after it is file data, and the newline
        // that would have been in the name lands where the status byte belongs.
        let mut d = decoder(true);
        let (_, result) = run(&mut d, b"D0755 0 top\nC0644 1 a\nb\nx\0");
        assert_eq!(result, Err(ProtocolError::BadStatus(b'\n')));
    }

    #[test]
    fn directories_are_refused_unless_requested() {
        let mut d = decoder(false);
        let (_, result) = run(&mut d, b"D0755 0 top\n");
        assert_eq!(result, Err(ProtocolError::DirectoryNotAllowed));
    }

    #[test]
    fn limits_are_enforced_before_anything_is_allocated() {
        let limits = SinkLimits {
            max_file_size: 100,
            max_total_bytes: 150,
            max_entries: 3,
            max_depth: 2,
        };
        let new = || {
            SinkDecoder::new(
                SinkRequest {
                    top_name: "top".into(),
                    recursive: true,
                },
                limits,
            )
        };
        let (_, r) = run(&mut new(), b"C0644 101 top\n");
        assert_eq!(
            r,
            Err(ProtocolError::FileTooLarge {
                size: 101,
                limit: 100
            })
        );
        let (_, r) = run(&mut new(), b"C0644 9223372036854775807 top\n");
        assert!(matches!(r, Err(ProtocolError::FileTooLarge { .. })));
        let (_, r) = run(&mut new(), b"D0755 0 top\nC0644 100 a\n");
        assert_eq!(r, Ok(()));
        let big = {
            let mut stream = b"D0755 0 top\nC0644 100 a\n".to_vec();
            stream.extend([7u8; 100]);
            stream.push(0);
            stream.extend(b"C0644 51 b\n");
            stream
        };
        let (_, r) = run(&mut new(), &big);
        assert_eq!(r, Err(ProtocolError::TotalTooLarge(150)));
        let (_, r) = run(&mut new(), b"D0755 0 top\nD0755 0 a\nD0755 0 b\n");
        assert_eq!(r, Err(ProtocolError::TooDeep(2)));
        let (_, r) = run(
            &mut new(),
            b"D0755 0 top\nC0644 0 a\n\0C0644 0 b\n\0C0644 0 c\n",
        );
        assert_eq!(r, Err(ProtocolError::TooManyEntries(3)));
    }

    #[test]
    fn lines_are_bounded_and_the_buffer_never_grows_past_the_bound() {
        let mut d = decoder(true);
        let mut stream = b"C0644 1 ".to_vec();
        stream.extend(std::iter::repeat_n(b'a', MAX_LINE_BYTES));
        let (_, result) = run(&mut d, &stream);
        assert_eq!(result, Err(ProtocolError::LineTooLong));
        assert!(d.line.len() <= MAX_LINE_BYTES);
        // Never a newline: feed in pieces and watch the buffer.
        let mut d = decoder(true);
        let mut out = Vec::new();
        let mut error = None;
        for _ in 0..(MAX_LINE_BYTES / 64 + 2) {
            if let Err(e) = d.feed(&[b'D'; 64], &mut out) {
                error = Some(e);
                break;
            }
            assert!(d.line.len() <= MAX_LINE_BYTES);
        }
        assert_eq!(error, Some(ProtocolError::LineTooLong));
    }

    #[test]
    fn remote_messages_become_sanitized_errors() {
        let mut d = decoder(false);
        let (_, r) = run(&mut d, b"\x01scp: /x: No such file or directory\n");
        assert_eq!(
            r,
            Err(ProtocolError::RemoteWarning(
                "scp: /x: No such file or directory".into()
            ))
        );
        let mut d = decoder(false);
        let (_, r) = run(&mut d, b"\x02bye\x1b[2J\n");
        assert_eq!(r, Err(ProtocolError::RemoteFatal("bye?[2J".into())));
        // An error status after the data is an error too.
        let mut d = decoder(false);
        let (_, r) = run(&mut d, b"C0644 1 top\nx\x01read error\n");
        assert_eq!(r, Err(ProtocolError::RemoteWarning("read error".into())));
    }

    #[test]
    fn a_recursive_request_goes_on_after_an_item_warning() {
        let stream = b"D0755 0 top\nC0644 1 a\nx\0\x01scp: b: Permission denied\nC0644 1 c\ny\0E\n";
        let mut d = decoder(true);
        let (events, result) = run(&mut d, stream);
        assert_eq!(result, Ok(()));
        assert_eq!(
            events,
            [
                SinkEvent::Dir {
                    mode: 0o755,
                    name: "top".into(),
                    depth: 1
                },
                file_event(1, "a", 1),
                SinkEvent::Data(b"x".to_vec()),
                SinkEvent::FileEnd,
                SinkEvent::Warning("scp: b: Permission denied".into()),
                file_event(1, "c", 1),
                SinkEvent::Data(b"y".to_vec()),
                SinkEvent::FileEnd,
                SinkEvent::EndDir,
            ]
        );
        assert!(d.is_complete());
    }

    #[test]
    fn a_message_outside_a_requested_directory_ends_the_transfer() {
        // Without `-r` there is no directory, and before the top-level entry the message is
        // about the requested path itself.
        for recursive in [false, true] {
            let mut d = decoder(recursive);
            let (events, result) =
                run(&mut d, b"\x01scp: top: Permission denied\nC0644 1 top\nx\0");
            assert_eq!(
                result,
                Err(ProtocolError::RemoteWarning(
                    "scp: top: Permission denied".into()
                ))
            );
            assert!(events.is_empty());
        }
        // The same inside a directory of a stream without `-r` cannot happen: `D` is refused.
        let mut d = decoder(false);
        let (_, result) = run(&mut d, b"D0755 0 top\n\x01scp: b: x\n");
        assert_eq!(result, Err(ProtocolError::DirectoryNotAllowed));
    }

    #[test]
    fn a_warning_decodes_the_same_in_any_chunking() {
        let stream = b"D0755 0 top\n\x01bad\x1b[2J\nE\n";
        for size in 1..stream.len() {
            let mut d = decoder(true);
            let mut events = Vec::new();
            for chunk in stream.chunks(size) {
                d.feed(chunk, &mut events).unwrap();
            }
            assert_eq!(events[1], SinkEvent::Warning("bad?[2J".into()), "{size}");
            assert!(d.is_complete());
        }
    }

    #[test]
    fn only_a_warning_between_records_is_survivable() {
        for (stream, expected) in [
            // Fatal stays fatal in a recursive transfer.
            (
                &b"D0755 0 top\nC0644 1 a\nx\0\x02bye\n"[..],
                ProtocolError::RemoteFatal("bye".into()),
            ),
            // So does an error status after the data of a file: its content cannot be trusted.
            (
                b"D0755 0 top\nC0644 1 a\nx\x01read error\n",
                ProtocolError::RemoteWarning("read error".into()),
            ),
        ] {
            let mut d = decoder(true);
            let (_, result) = run(&mut d, stream);
            assert_eq!(result, Err(expected));
        }
    }

    #[test]
    fn warnings_count_against_the_entry_limit() {
        let limits = SinkLimits {
            max_entries: 3,
            ..SinkLimits::default()
        };
        let mut d = SinkDecoder::new(request(true), limits);
        let (events, result) = run(&mut d, b"D0755 0 top\n\x01a\n\x01b\n\x01c\n");
        assert_eq!(result, Err(ProtocolError::TooManyEntries(3)));
        assert_eq!(events.len(), 3, "the directory and two warnings");
    }

    #[test]
    fn protocol_violations_fail_closed() {
        for stream in [
            &b"\0"[..],
            b"X\n",
            b"E\n",
            b"D0755 0 top\nE\nE\n",
            b"T1 0 2 0\nT1 0 2 0\n",
            b"T1 0 2 0\nC0644 1 top\nx\0x",
            b"C0644 1 top\nx\x05",
            b"D0755 0 top\nT1 0 2 0\nE\n",
        ] {
            let mut d = decoder(true);
            let (_, result) = run(&mut d, stream);
            assert!(result.is_err(), "{:?}", String::from_utf8_lossy(stream));
        }
    }

    #[test]
    fn end_of_stream_is_only_fine_after_the_requested_entry() {
        assert_eq!(decoder(false).finish(), Err(ProtocolError::UnexpectedEof));
        for partial in [
            &b"C0644 5 top\nhe"[..],
            b"C0644 5 top\nhello",
            b"C0644 5 top",
            b"D0755 0 top\n",
            b"\x01msg",
        ] {
            let mut d = decoder(true);
            let (_, result) = run(&mut d, partial);
            assert_eq!(result, Ok(()));
            assert_eq!(d.finish(), Err(ProtocolError::UnexpectedEof));
        }
        let mut d = decoder(true);
        let (_, result) = run(&mut d, b"D0755 0 top\nE\n");
        assert_eq!(result, Ok(()));
        assert_eq!(d.finish(), Ok(()));
    }
}
