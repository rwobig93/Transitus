//! Seed corpus generator and corpus replay test (test builds only).
//!
//! `cargo test --manifest-path fuzz/Cargo.toml -- --ignored write_seeds` regenerates
//! `fuzz/corpus/vt_parser/`, `fuzz/corpus/grid_ops/` and `fuzz/corpus/scp_parser/`; the always-on
//! `corpus_and_regressions_replay_cleanly` test runs every committed seed and every saved
//! reproducer under `fuzz/regressions/<target>/` through the same harness the fuzzer uses.
//!
//! The vt_parser byte scripts are copies of the ones in
//! `crates/transitus-term/tests/conformance.rs` (`MALFORMED`, `SENSITIVE`, `noise` and the
//! scripted vttest / esctest style sequences); that file stays the source of truth and is
//! not modified. The exact advisory payloads come from `transitus_term::cve_payloads`, which
//! the gate regression tests share. The other escape-injection payloads are written out here from the public
//! descriptions of the 2023 terminal escape-sequence CVE class (title report / DECRQSS /
//! OSC 52 read-back injection, font and color queries, oversized OSC).

use std::fs;
use std::path::{Path, PathBuf};

use transitus_term::cve_payloads;

use crate::grid_ops::Op;
use crate::vt_parser::VtParserCase;
use crate::{grid_ops, scp_parser, vt_parser};

const GATE_DENY: u8 = 0;
const GATE_ALLOW: u8 = 1;
const GATE_CONFIRM: u8 = 2;
const GATE_ALLOW_NO_REPLIES: u8 = 3;
const RESIZES: u8 = 1 << 2;
const SMALL_SCROLLBACK: u8 = 1 << 3;
const NO_HISTORY: u8 = 2 << 3;
const TEXT_SINK: u8 = 1 << 5;

fn corpus_dir(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target)
}

fn write_seed(target: &str, name: &str, input: &[u8]) {
    let dir = corpus_dir(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), input).unwrap();
}

// vt_parser seeds

/// Truncated, oversized, out-of-range and nonsensical sequences (conformance `MALFORMED`).
const MALFORMED: &[&[u8]] = &[
    b"\x1b[",
    b"\x1b[99999999999999999999H",
    b"\x1b[;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;m",
    b"\x1b[1:2:3:4:5:6:7:8:9:1:2:3:4:5:6:7:8:9:1:2:3:4:5:6:7:8:9:1:2:3:4:5:6:7m",
    b"\x1b[65535;65535r\x1b[65535L\x1b[65535M\x1b[65535@\x1b[65535P\x1b[65535S\x1b[65535T",
    b"\x1b[65535X\x1b[65535b\x1b[65535I\x1b[65535Z\x1b[65535E\x1b[65535F\x1b[65535d",
    b"\x1b[38;2m\x1b[38;5m\x1b[48:2m\x1b[38;2;1;2m\x1b[58m\x1b[38:2:1m\x1b[48;2;65535;0;0m",
    b"\x1b]\x07\x1b]52\x07\x1b]52;;\x07\x1b]8;;\x07\x1b]8\x07\x1b];;;\x07",
    b"\x1b]4;999;?\x07\x1b]4;1\x07\x1b]10;;;;;\x07\x1b]104;x;300\x07\x1b]4;;\x07",
    b"\x1b]2;\xff\xfe\x07\x1b]99999999999;x\x07\x1b]-1;x\x07",
    b"\x1bP\x1bP$q\x1bP$qm\x1b\\\x1b\\\x1bX sos \x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\",
    b"\xff\xfe\xc3\x28\xe2\x82\xf0\x9f\x98\xed\xa0\x80\xc0\xaf",
    b"\x1b[?1049h\x1b[?1049h\x1b[?1049l\x1b[?1049l\x1b[?1048l\x1b[?47l\x1b[?1047h",
    b"\x1b8\x1b8\x1b[u\x1b#8\x1b[2J\x1b[3J\x1b[5J\x1b[9K",
    b"\x1b(\x1b)\x1b*\x1b+\x0e\x0f\x1bN\x1bO\x1b(0\x1bN",
    b"\x1b[0;0r\x1b[5;2r\x1b[?6h\x1b[H\x1bM\x1bM\x1bD\x1bE\x1b[?6l",
    b"\x9b\xc2\x9b31m\xc2\x84\xc2\x85\xc2\x88\xc2\x90",
    b"\x1b[t\x1b[22t\x1b[23t\x1b[23t\x1b[23t\x1b[18t\x1b[21;99t",
    b"\x1b[?2004;1000;1006;9999h\x1b[?$p\x1b[$p\x1b[?$y\x1b[ q\x1b[99 q",
    b"\x1b[1;1H\x1b[4h\xe4\xb8\xad\xcc\x81\x1b[1;79H\xe4\xb8\xad\xe4\xb8\xad\xe2\x80\x8b",
    b"\x1b[?7l\xe4\xb8\xad\xe4\xb8\xad\xe4\xb8\xad\x1b[?7h\x1b[b\x1b[!p\x1bc",
    b"\x1b[>1;2;3;4c\x1b[=c\x1b[?6n\x1b[?5n\x1b[>m\x1b[?m\x1b[>4;2m",
    b"\x18\x1a\x1b\x1b\x1b[\x1b]\x1bP\x1b\x07\x00\x7f",
];

/// Sequences that need a gate decision (conformance `SENSITIVE`).
const SENSITIVE: &[u8] = b"\x1b]52;c;aGVsbG8=\x07\x1b]52;c;?\x07\x1b[21t\x1b[20t\x1bP$qm\x1b\\\x1b]11;?\x07\x1b]4;1;?\x07";

/// Scripted vttest / esctest style sequences, one per conformance test.
const SCRIPTS: &[(&str, &[u8])] = &[
    ("cursor_movement", b"\x1b[5;10H\x1b[2A\x1b[3B\x1b[4C\x1b[20D\x1b[99;99H\x1b[H\x1b[3;4f\x1b[7G\x1b[5d\x1b[2E\x1b[F\x1b[0A\x1b[5`\x1b[2a\x1b[e\x08\x08\x1b[99A"),
    ("status_reports", b"\x1b[3;7H\x1b[6n\x1b[5n\x1b[?6n\x1b[c\x1b[0c\x1b[>c\x1b[=c\x1b[1c"),
    ("origin_mode", b"\x1b[5;5H\x1b[3;6r\x1b[?6h\x1b[2;3H\x1b[99;1H\x1b[6n\x1b[?6l"),
    ("erase", b"\x1b#8\x1b[2;3H\x1b[K\x1b[3;3H\x1b[1K\x1b[4;3H\x1b[2K\x1b[1;4H\x1b[1J\x1b[2;2H\x1b[J\x1b[1;5H\x1b[X\x1b[2J"),
    ("erase_bce", b"\x1b[1;44m\x1b[2;1H\x1b[K"),
    ("erase_scrollback", b"0\r\n1\r\n2\r\nx\r\ny\x1b[3J"),
    ("sgr_basic", b"\x1b[1;4;31;42mX\x1b[22;24;39;49mY\x1b[93;104mZ\x1b[0;2;3;5;7;8;9mW\x1b[mV"),
    ("sgr_underline", b"\x1b[4:3mA\x1b[4:0mB\x1b[21mC\x1b[24mD"),
    ("sgr_256", b"\x1b[38;5;196;48;5;21mA\x1b[38:5:100mB\x1b[38;5;256mC"),
    ("sgr_true_color", b"\x1b[38;2;10;20;30mA\x1b[48:2::1:2:3mB\x1b[38:2:4:5:6mC\x1b[38;2;300;0;0;1mD\x1b[38;5m\x1b[38;2;1m\x1b[48:2mE\x1b[0;58:2::9:9:9;3mF"),
    ("scroll_region", b"0\r\n1\r\n2\r\n3\r\n4\r\n5\x1b[2;4r\x1b[4;1H\n\x1b[2;1H\x1bM\x1b[2S\x1b[T\x1b[r\x1b[6;1H\n"),
    ("invalid_scroll_region", b"\x1b[2;4r\x1b[4;4r\x1b[5;2r\x1b[3;99r"),
    ("insert_delete_lines", b"0\r\n1\r\n2\r\n3\r\n4\x1b[2;4r\x1b[3;5H\x1b[L\x1b[2M"),
    ("insert_delete_chars", b"abcdef\x1b[1;3H\x1b[2@\x1b[3P\x1b[2;1Hx\x1b[3b\x1b(0\x1b[3;1Hq\x1b[2b\x1b(B"),
    ("insert_newline_mode", b"\x1b[4habc\x1b[1;1HZ\x1b[4l\x1b[1;1HY\x1b[2;3H\x1b[20h\nb\x1b[20l\x1b[2;3H\nc"),
    ("autowrap", b"\x1b[?7labcdefghijkl\x1b[?7h\x1b[1;10HXY"),
    ("dec_private_modes", b"\x1b[?1h\x1b=\x1b[?25l\x1b[?2004h\x1b[?1004h\x1b[?1002h\x1b[?1006h\x1b[?2026h\x1b[?5h\x1b[?1000h\x1b[?1003h\x1b[?1000l\x1b[?1005l\x1b[?9h\x1b[?1;2004;1004;1006;2026;5;9l\x1b>\x1b[?25h"),
    ("mode_reports", b"\x1b[?2004h\x1b[?2004$p\x1b[?1000$p\x1b[?9999$p\x1b[4$p\x1b[?7$p"),
    ("alt_screen_1049", b"main\x1b[2;3H\x1b[31m\x1b[?1049h\x1b[0m\x1b[4;1Halt text\x1b[?1049l"),
    ("alt_screen_47_1047", b"main\x1b[?47hA\x1b[?47l\x1b[?1047hB\x1b[?1047l\x1b[?1048h\x1b[3;3H\x1b[?1048l"),
    ("cursor_style", b"\x1b[3 q\x1b[6 q\x1b[9 q\x1b[0 q"),
    ("save_restore_cursor", b"\x1b[1;31m\x1b[3;5H\x1b7\x1b[0m\x1b(0\x1b[H\x1b8Xq\x1b[2;2H\x1b[s\x1b[4;4H\x1b[u"),
    ("soft_reset", b"\x1b[2;4r\x1b[?6h\x1b[4h\x1b[?7l\x1b[?25l\x1b[1m\x1b[?2004h\x1b[!px"),
    ("dec_special_graphics", b"\x1b(0lqqk\x1b(B x\r\n\x1b)0a\x0eq\x0fq\r\n\x1b*0\x1bNxx"),
    ("tab_stops", b"\tX\x1b[1;4H\x1bH\x1b[1;1H\tY\x1b[1;4H\x1b[g\x1b[1;1H\tZ\x1b[2;1H\x1b[2I\x1b[Z\x1b[3g\x1b[3;1H\tW"),
    ("decaln", b"\x1b[2;3r\x1b[2;2Hab\x1b#8"),
    ("dcs_unsupported", b"\x1bPq#0;2;0;0;0#1!10~-\x1b\\ok\x1bP1000p\x01\x02 data\x1b\\!\x1bPqabc\x18?"),
    ("titles", b"\x1b]0;hello;world\x07\x1b]1;icon\x1b\\\x1b]2;a\xc2\x85b\x07\x1b[22t\x1b]2;tmp\x07\x1b[23t"),
    ("palette", b"\x1b]4;1;rgb:ff/00/00;2;#00ff00\x07\x1b]11;#102030\x1b\\\x1b]10;#abc;#def\x07\x1b]104;1\x07\x1b]104\x07\x1b]111\x07"),
    ("hyperlinks", b"\x1b]8;id=x;https://example.com/a;b\x1b\\link\x1b]8;;\x1b\\ tail\x1b[1;2Hzz\x1b[2;1H\x1b]8;;javascript:\x07\x1b]8;;bad\x01uri\x07x\x1b]8;;\x07\x1b[2J"),
    ("hyperlink_scrolls", b"\x1b]8;;https://a\x07ab\x1b]8;;\x07\r\n\r\n\r\n"),
    ("clipboard_writes", b"\x1b]52;;aGVsbG8=\x07\x1b]52;c;!!notbase64\x07\x1b]52;pc;?\x1b\\\x1b]52;c;aGk=\x07"),
    ("decrqss_replies", b"\x1b]2;my title\x07\x1b]1;ico\x07\x1b[21t\x1b[20t\x1b[1;38;5;200;44m\x1bP$qm\x1b\\\x1b[5;20r\x1bP$qr\x1b\\\x1b[6 q\x1bP$q q\x1b\\\x1bP$qevil;rm -rf ~\x1b\\\x1b]11;?\x07\x1b]10;?\x1b\\\x1b]4;196;?\x07"),
    ("wide_and_combining", "\x1b[?7h\u{4e2d}\u{4e2d}\u{4e2d}e\u{301}\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}\u{1f1e9}\u{1f1ea}\u{fe0f}\u{200b}x".as_bytes()),
];

/// Escape-injection payloads modelled on the 2023 terminal escape-sequence CVE class: an
/// attacker-controlled stream tries to make the terminal answer with, or act on, data it
/// must not (title reports carrying attacker text back, DECRQSS echo, clipboard read-back,
/// window manipulation, font and color queries, paste-marker spoofing, oversized fields).
const CVE_PATTERNS: &[(&str, &[u8])] = &[
    ("title_report_injection", b"\x1b]2;\x1b[21t;rm -rf ~\r\x07\x1b[21t"),
    ("title_report_newline", b"\x1b]0;id\n\r\x07\x1b[21t\x1b[20t"),
    ("decrqss_echo", b"\x1bP$q\r;rm -rf ~;\x1b\\\x1bP$q\x1b[21t\x1b\\"),
    ("decrqss_terminated_early", b"\x1bP$qm\x18\x1bP$q\x9c\x1bP$q\x07"),
    ("osc52_read_exfil", b"\x1b]52;c;?\x07\x1b]52;p;?\x07\x1b]52;s;?\x07\x1b]52;cpqs01234567;?\x1b\\"),
    ("osc52_write_huge_selection", b"\x1b]52;cccccccccccccccccccc;AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x07"),
    ("window_manipulation", b"\x1b[8;1000;1000t\x1b[3;0;0t\x1b[9;1t\x1b[10;1t\x1b[11t\x1b[13t\x1b[14t\x1b[15t\x1b[16t\x1b[18t\x1b[19t\x1b[20t\x1b[21t\x1b[22;0t\x1b[23;0t"),
    ("font_and_color_queries", b"\x1b]50;?\x07\x1b]4;0;?;1;?;2;?\x07\x1b]10;?\x07\x1b]11;?\x07\x1b]12;?\x07\x1b]17;?\x07\x1b]19;?\x07\x1b]104;0;1;2;3\x07"),
    ("paste_marker_spoof", b"\x1b[?2004h\x1b[200~ls\x1b[201~\n\x1b[?2004l\x1b[200~"),
    ("osc8_control_bytes", b"\x1b]8;;http://a\x1b[31m\x07\x1b]8;;http://b\x08\x08\x08c\x07text\x1b]8;;\x07"),
    ("osc_string_terminator_abuse", b"\x1b]0;a\x1b\\\x1b\\\x1b]0;b\x9c\x9d\x9e\x9f\x1b]0;c\x18\x1a"),
    ("reply_flood", b"\x1b[6n\x1b[6n\x1b[6n\x1b[6n\x1b[c\x1b[c\x1b[c\x1b[c\x1b[5n\x1b[5n\x1b[?6n\x1b[?6n\x1b[?2004$p\x1b[?2004$p"),
    ("cursor_report_after_resize_sequences", b"\x1b[999;999H\x1b[6n\x1b[0;0H\x1b[6n\x1b[?6h\x1b[999;999H\x1b[6n"),
    ("dcs_tmux_passthrough", b"\x1bPtmux;\x1b\x1b]52;c;?\x07\x1b\\\x1bP1000p%\x1b\\\x1b\x50+q544e\x1b\\"),
    ("ansi_bomb_repeat", b"x\x1b[65535b\x1b[65535b\x1b[65535b\x1b[65535b"),
    ("sixel_and_kitty_graphics", b"\x1bPq\"1;1;100;100#0;2;0;0;0#0!100~\x1b\\\x1b_Gf=24,s=1000,v=1000,a=T;AAAA\x1b\\"),
    ("bidi_and_c1_controls", b"\x9b31m\x90q\x9c\x9d0;title\x9c\x84\x85\x88\x8d\x8e\x8f"),
];

fn noise(seed: u64, len: usize) -> Vec<u8> {
    const ALPHABET: &[u8] = b"\x1b\x1b\x1b[[]P\\;;:?$ !>#()0123456789mHJKLMPSTXr\
        hlqtnc@bdg87DEMcN\x07\x08\t\n\r\x0e\x0f\x18\x9c\xc2\xe4\xb8\xadxy \xf0\x9f\x98\x80";
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let r = usize::try_from(state >> 33).unwrap_or(0);
            if r % 8 == 0 {
                (state >> 24) as u8
            } else {
                ALPHABET[r % ALPHABET.len()]
            }
        })
        .collect()
}

/// Seed file name of the `n`th entry of `cve_payloads::REGRESSIONS`.
fn regression_seed_name(n: usize, id: &str) -> String {
    format!("cve_{n}_{}", id.replace('-', "_"))
}

fn regression_case(payload: &[u8]) -> Vec<u8> {
    VtParserCase::encode(GATE_ALLOW | TEXT_SINK, 24, 80, 0, payload)
}

fn write_vt_parser_seeds() {
    let target = "vt_parser";
    let case = |flags: u8, rows: u8, cols: u8, chunk: u8, stream: &[u8]| {
        VtParserCase::encode(flags, rows, cols, chunk, stream)
    };
    for (i, script) in MALFORMED.iter().enumerate() {
        // Alternate sizes, gates and chunking so both tiny and normal windows are covered.
        let (rows, cols) = [(24, 80), (3, 4), (1, 2), (5, 7)][i % 4];
        let gate = [GATE_ALLOW, GATE_DENY, GATE_CONFIRM, GATE_ALLOW_NO_REPLIES][i % 4];
        let chunk = [0, 1, 7, 0][i % 4];
        let flags = gate | RESIZES | TEXT_SINK;
        write_seed(
            target,
            &format!("malformed_{i:02}"),
            &case(flags, rows, cols, chunk, script),
        );
    }
    for (name, script) in SCRIPTS {
        write_seed(
            target,
            &format!("script_{name}"),
            &case(GATE_ALLOW | RESIZES, 10, 20, 0, script),
        );
    }
    for (n, (id, payload)) in cve_payloads::REGRESSIONS.iter().enumerate() {
        write_seed(
            target,
            &regression_seed_name(n, id),
            &regression_case(payload),
        );
    }
    for (name, script) in CVE_PATTERNS {
        write_seed(
            target,
            &format!("cve_{name}"),
            &case(GATE_ALLOW | TEXT_SINK, 24, 80, 0, script),
        );
        write_seed(
            target,
            &format!("cve_{name}_denied"),
            &case(GATE_DENY, 24, 80, 3, script),
        );
    }
    for (gate, name) in [
        (GATE_DENY, "deny"),
        (GATE_ALLOW, "allow"),
        (GATE_CONFIRM, "confirm"),
        (GATE_ALLOW_NO_REPLIES, "allow_no_replies"),
    ] {
        write_seed(
            target,
            &format!("sensitive_{name}"),
            &case(gate, 4, 20, 0, SENSITIVE),
        );
    }
    for seed in 1..=4u64 {
        let flags = [GATE_ALLOW, GATE_DENY, GATE_CONFIRM, GATE_ALLOW][seed as usize - 1]
            | RESIZES
            | if seed == 3 { SMALL_SCROLLBACK } else { 0 };
        write_seed(
            target,
            &format!("noise_{seed}"),
            &case(flags, 6, 12, 17 * seed as u8, &noise(seed, 4096)),
        );
    }
    // History-heavy streams under tight scrollback limits (eviction) and with history off.
    let numbered: Vec<u8> = (0..300)
        .flat_map(|i| format!("line {i} {}\r\n", "x".repeat(i % 40)).into_bytes())
        .collect();
    write_seed(
        target,
        "scrollback_eviction",
        &case(GATE_DENY | SMALL_SCROLLBACK | RESIZES, 8, 30, 64, &numbered),
    );
    write_seed(
        target,
        "scrollback_disabled",
        &case(GATE_DENY | NO_HISTORY | RESIZES, 8, 30, 64, &numbered),
    );
    // OSC payload past MAX_SEQUENCE_BYTES (64 KiB): the oversize path drops it and counts it.
    let mut oversized = b"\x1b]0;".to_vec();
    oversized.extend(std::iter::repeat_n(b'A', 66 * 1024));
    oversized.extend_from_slice(b"\x07after");
    write_seed(
        target,
        "osc_oversized",
        &case(GATE_ALLOW, 24, 80, 0, &oversized),
    );
}

// grid_ops seeds

/// Builds a `grid_ops` input: 3 header bytes, then opcodes with their arguments.
struct OpsBuilder(Vec<u8>);

impl OpsBuilder {
    fn new(limits: u8, rows: u8, cols: u8) -> Self {
        Self(vec![limits, rows, cols])
    }

    fn op(mut self, op: Op, args: &[u8]) -> Self {
        self.0.push(op.opcode());
        self.0.extend_from_slice(args);
        self
    }

    fn text(self, text: &str) -> Self {
        let bytes = text.as_bytes();
        let len = bytes.len().min(255);
        let mut args = vec![len as u8];
        args.extend_from_slice(&bytes[..len]);
        self.op(Op::Write, &args)
    }

    fn repeat(self, text: &str, count: u8) -> Self {
        let mut args = vec![text.len() as u8];
        args.extend_from_slice(text.as_bytes());
        args.push(count);
        self.op(Op::WriteRepeat, &args)
    }

    fn line(self, text: &str) -> Self {
        self.text(text)
            .op(Op::CarriageReturn, &[])
            .op(Op::Linefeed, &[1])
    }

    fn resize(self, rows: u8, cols: u8) -> Self {
        self.op(Op::Resize, &[rows, cols])
    }

    fn build(self) -> Vec<u8> {
        self.0
    }
}

/// `count` encodings for [`crate::reader::Reader::count`].
const COUNT_U16_MAX: u8 = 250;
const COUNT_USIZE_MAX: u8 = 255;

fn write_grid_ops_seeds() {
    let target = "grid_ops";
    let wrapped = "the quick brown fox jumps over the lazy dog 0123456789 ";
    let wide = "\u{4e2d}\u{6587}\u{5b57}\u{1f468}\u{200d}\u{1f469}e\u{301}\u{1f1e9}\u{1f1ea}";

    // Zero-width and single-column window sizes (dimension 0 and 1 clamp to the minimum).
    let mut zero_width = OpsBuilder::new(0, 24, 80);
    for i in 0..30 {
        zero_width = zero_width.line(&format!("{i} {wrapped}{wrapped}"));
    }
    let zero_width = zero_width
        .resize(24, 0)
        .resize(0, 0)
        .resize(24, 1)
        .op(Op::FinishReflow, &[])
        .resize(24, 80)
        .op(Op::FinishReflow, &[])
        .build();
    write_seed(target, "zero_and_single_column_resize", &zero_width);

    // Wide characters and clusters at a two-column width, and wrapping on a five-column one.
    let mut wide_seed = OpsBuilder::new(0, 6, 1);
    for _ in 0..8 {
        wide_seed = wide_seed.line(wide);
    }
    let wide_seed = wide_seed
        .resize(6, 5)
        .resize(6, 3)
        .resize(6, 2)
        .op(Op::FinishReflow, &[])
        .resize(6, 40)
        .op(Op::FinishReflow, &[])
        .build();
    write_seed(target, "wide_clusters_narrow_widths", &wide_seed);

    // Huge scrollback: fill past 100k lines, then narrow and widen with chunked reflow.
    let mut huge = OpsBuilder::new(3, 24, 80);
    for _ in 0..6 {
        huge = huge.repeat("0123456789abcdef", 200);
    }
    let huge = huge
        .op(Op::Linefeed, &[COUNT_U16_MAX])
        .op(Op::Linefeed, &[COUNT_U16_MAX])
        .op(Op::Linefeed, &[COUNT_U16_MAX])
        .resize(24, 40)
        .op(Op::ReflowStep, &[100])
        .op(Op::ReflowStep, &[1])
        .resize(30, 120)
        .op(Op::FinishReflow, &[])
        .resize(24, 80)
        .build();
    write_seed(target, "huge_scrollback_reflow", &huge);

    // Resizes issued while a chunked reflow is still pending.
    let mut mid_reflow = OpsBuilder::new(3, 10, 60);
    for i in 0..120 {
        mid_reflow = mid_reflow.line(&format!("{i} {wrapped}{wrapped}"));
    }
    let mid_reflow = mid_reflow
        .resize(10, 20)
        .op(Op::ReflowStep, &[3])
        .resize(10, 90)
        .op(Op::ReflowStep, &[3])
        .resize(4, 7)
        .op(Op::ReflowStep, &[1])
        .resize(10, 60)
        .op(Op::FinishReflow, &[])
        .build();
    write_seed(target, "resize_mid_reflow", &mid_reflow);

    // Selection anchors across reflow, eviction and clearing.
    let mut selection = OpsBuilder::new(1, 8, 40);
    for i in 0..60 {
        selection = selection.line(&format!("{i} {wrapped}"));
    }
    let selection = selection
        .op(Op::SetSelection, &[2, 0, 3, 1, 0, 90])
        .op(Op::SelectionText, &[])
        .resize(8, 13)
        .op(Op::SelectionText, &[])
        .op(Op::SelectCursorRow, &[])
        .resize(8, 70)
        .op(Op::FinishReflow, &[])
        .op(Op::SelectionText, &[])
        .op(
            Op::SetSelection,
            &[0xff, 0xff, COUNT_USIZE_MAX, 0, 0, COUNT_USIZE_MAX],
        )
        .op(Op::SelectionText, &[])
        .op(Op::ClearScrollback, &[])
        .op(Op::SelectionText, &[])
        .build();
    write_seed(target, "selection_anchors", &selection);

    // Scroll region and edit operations with extreme counts.
    let mut edits = OpsBuilder::new(0, 12, 20).text(wrapped);
    for op in [
        Op::InsertLines,
        Op::DeleteLines,
        Op::InsertChars,
        Op::DeleteChars,
        Op::EraseChars,
        Op::ScrollRegionUp,
        Op::ScrollRegionDown,
        Op::ScrollUp,
    ] {
        for count in [0, 1, 255, COUNT_U16_MAX, COUNT_USIZE_MAX] {
            edits = edits.op(op, &[count]);
        }
    }
    let edits = edits
        .op(Op::SetScrollRegion, &[0, 0])
        .op(Op::SetScrollRegion, &[5, 2])
        .op(Op::SetScrollRegion, &[3, 9])
        .op(Op::SetCursor, &[4, 4])
        .op(Op::InsertLines, &[COUNT_USIZE_MAX])
        .op(Op::ReverseIndex, &[])
        .op(Op::SetCursor, &[3, 0])
        .op(Op::ReverseIndex, &[])
        .op(Op::ResetScrollRegion, &[])
        .op(Op::EraseInDisplay, &[0])
        .op(Op::EraseInDisplay, &[1])
        .op(Op::EraseInLine, &[2])
        .op(Op::FillScreen, &[0x45, 0])
        .op(Op::SetPen, &[4, 1])
        .op(Op::EraseInDisplay, &[2])
        .build();
    write_seed(target, "scroll_region_and_edits", &edits);

    // Alternate screen with resizes and cursor save / restore.
    let alt = OpsBuilder::new(0, 6, 20)
        .line("primary one")
        .line("primary two")
        .op(Op::SaveCursor, &[])
        .op(Op::SwapAlt, &[])
        .text("alternate screen text that wraps around the window")
        .resize(3, 9)
        .op(Op::FillScreen, &[0x58, 0])
        .op(Op::SwapAlt, &[])
        .op(Op::RestoreCursor, &[])
        .resize(6, 40)
        .op(Op::FinishReflow, &[])
        .op(Op::SetAutowrap, &[0])
        .repeat("abcdefghij", 20)
        .op(Op::SetAutowrap, &[1])
        .repeat("abcdefghij", 20)
        .build();
    write_seed(target, "alt_screen_resize", &alt);

    // History disabled and tiny limits mixed with config changes.
    let mut limits = OpsBuilder::new(2, 5, 30);
    for i in 0..40 {
        limits = limits.line(&format!("{i} {wrapped}"));
    }
    let limits = limits
        .op(Op::SetScrollbackConfig, &[1])
        .repeat("0123456789", 200)
        .op(Op::SetScrollbackConfig, &[3])
        .repeat("0123456789", 200)
        .op(Op::SetScrollbackConfig, &[2])
        .resize(5, 12)
        .op(Op::FinishReflow, &[])
        .build();
    write_seed(target, "scrollback_limit_changes", &limits);

    // Single-cell repeated prints of odd code points (combining, wide, astral, controls).
    let mut prints = OpsBuilder::new(1, 4, 3);
    for code in [
        0x0301u16, 0x200b, 0x200d, 0xfe0f, 0x4e2d, 0x0007, 0xfffd, 0xd7ff,
    ] {
        for plane in [0, 1, 2] {
            prints = prints.op(Op::Print, &[code as u8, (code >> 8) as u8, plane]);
        }
    }
    write_seed(target, "odd_code_points", &prints.build());
}

// scp_parser seeds

/// Header bits of the `scp_parser` input (see `scp_parser.rs`).
const SCP_RECURSIVE: u8 = 1 << 3;
const SCP_TIGHT: u8 = 1 << 4;

/// A `scp_parser` input: header (flags, top-name selector) + the peer's bytes.
fn scp_input(flags: u8, top: u8, stream: &[u8]) -> Vec<u8> {
    let mut input = vec![flags, top];
    input.extend_from_slice(stream);
    input
}

fn write_scp_parser_seeds() {
    let target = "scp_parser";
    let seed = |name: &str, flags: u8, top: u8, stream: &[u8]| {
        write_seed(target, name, &scp_input(flags, top, stream));
    };
    // Well-formed transfers (top names: 0 file.txt, 1 top, 2 "a b", 3 ..x, 4 d).
    seed("file", 0, 0, b"C0644 5 file.txt\nhello\0");
    seed("file_one_byte_chunks", 1, 0, b"C0644 5 file.txt\nhello\0");
    seed("file_seven_byte_chunks", 4, 0, b"C0644 5 file.txt\nhello\0");
    seed("file_name_with_spaces", 0, 2, b"C0600 3 a b\nabc\0");
    seed("file_dotted_name", 0, 3, b"C0644 1 ..x\nx\0");
    seed("zero_length_file", 0, 0, b"C0644 0 file.txt\n\0");
    seed(
        "times_then_file",
        SCP_RECURSIVE,
        0,
        b"T1700000000 0 1700000001 0\nC0644 2 file.txt\nhi\0",
    );
    seed(
        "tree",
        SCP_RECURSIVE,
        1,
        b"T1 0 2 0\nD0755 0 top\nC0644 2 a\nhi\0D0700 0 sub\nC0644 0 b\n\0E\nE\n",
    );
    seed(
        "tree_chunked_by_three",
        SCP_RECURSIVE | 3,
        1,
        b"D0755 0 top\nD0755 0 sub\nT5 0 6 0\nC0644 1 f\nx\0E\nE\n",
    );
    seed("empty_directory", SCP_RECURSIVE, 4, b"D0755 0 d\nE\n");
    seed("big_size_field", 0, 0, b"C0644 5368709120 file.txt\n");
    // Attacks.
    seed(
        "cve_2019_6111_other_name",
        0,
        0,
        b"C0644 3 authorized_keys\nabc\0",
    );
    seed(
        "cve_2019_6111_other_dir",
        SCP_RECURSIVE,
        1,
        b"D0755 0 .ssh\nC0644 3 authorized_keys\nabc\0E\n",
    );
    seed(
        "cve_2018_20685_dot_dir",
        SCP_RECURSIVE,
        1,
        b"D0755 0 top\nD0755 0 .\nE\nE\n",
    );
    seed(
        "dotdot_dir",
        SCP_RECURSIVE,
        1,
        b"D0755 0 top\nD0755 0 ..\nE\nE\n",
    );
    seed(
        "empty_name",
        SCP_RECURSIVE,
        1,
        b"D0755 0 top\nC0644 1 \nx\0E\n",
    );
    seed(
        "traversal_name",
        SCP_RECURSIVE,
        1,
        b"D0755 0 top\nC0644 1 ../../etc/passwd\nx\0E\n",
    );
    seed(
        "backslash_name",
        SCP_RECURSIVE,
        1,
        b"D0755 0 top\nC0644 1 ..\\evil\nx\0E\n",
    );
    seed(
        "newline_in_name",
        SCP_RECURSIVE,
        1,
        b"D0755 0 top\nC0644 1 a\nb\nx\0E\n",
    );
    seed(
        "escape_in_name",
        SCP_RECURSIVE,
        1,
        b"D0755 0 top\nC0644 1 \x1b[2Jevil\nx\0E\n",
    );
    seed("invalid_utf8_name", 0, 0, b"C0644 1 \xff\xfe\nx\0");
    seed(
        "second_top_level_entry",
        0,
        0,
        b"C0644 1 file.txt\nx\0C0644 1 other\ny\0",
    );
    seed("unbalanced_end", SCP_RECURSIVE, 1, b"D0755 0 top\nE\nE\n");
    seed("dangling_times", SCP_RECURSIVE, 1, b"T1 0 2 0\nT1 0 2 0\n");
    seed("directory_without_r", 0, 1, b"D0755 0 top\nE\n");
    seed("bad_status_byte", 0, 0, b"C0644 1 file.txt\nx\x07");
    seed(
        "oversized_size",
        0,
        0,
        b"C0644 99999999999999999999 file.txt\n",
    );
    seed(
        "size_over_i64",
        0,
        0,
        b"C0644 9223372036854775808 file.txt\n",
    );
    seed("bad_mode", 0, 0, b"C0999 1 file.txt\nx\0");
    seed(
        "times_out_of_range",
        SCP_RECURSIVE,
        0,
        b"T1 1000000 2 0\nC0644 0 file.txt\n\0",
    );
    let mut long_line = b"C0644 1 ".to_vec();
    long_line.extend(std::iter::repeat_n(b'a', 2000));
    seed("unterminated_long_line", 0, 0, &long_line);
    seed(
        "too_many_entries_tight",
        SCP_RECURSIVE | SCP_TIGHT,
        1,
        b"D0755 0 top\nC0644 0 a\n\0C0644 0 b\n\0C0644 0 c\n\0C0644 0 d\n\0C0644 0 e\n\0C0644 0 f\n\0C0644 0 g\n\0C0644 0 h\n\0",
    );
    seed(
        "too_deep_tight",
        SCP_RECURSIVE | SCP_TIGHT,
        1,
        b"D0755 0 top\nD0755 0 a\nD0755 0 b\nD0755 0 c\nE\nE\nE\nE\n",
    );
    seed(
        "total_over_limit_tight",
        SCP_RECURSIVE | SCP_TIGHT,
        1,
        b"D0755 0 top\nC0644 60 a\n\0C0644 60 b\n\0C0644 60 c\n\0C0644 60 d\n\0",
    );
    // Messages and acknowledgements.
    seed("ack_ok", 0, 0, b"\0\0\0");
    seed(
        "ack_warning",
        0,
        0,
        b"\x01scp: /x: No such file or directory\n",
    );
    seed(
        "ack_fatal_with_escapes",
        0,
        0,
        b"\x02\x1b[2J\x1b]0;evil\x07gone\n",
    );
    seed("ack_unterminated", 0, 0, b"\x01no newline");
    seed("ack_junk", 0, 0, b"C0644 1 f\n");
    // Remote paths for the quoting check (the stream is the path).
    seed("path_plain", 0, 0, b"/srv/data/file.txt");
    seed("path_injection", 0, 0, b"/srv/x'; touch /tmp/pwned; echo '");
    seed("path_expansions", 0, 0, b"$(reboot) `id` ${HOME} ~/x *.txt");
    seed("path_leading_dash", 0, 0, b"-rf /");
    seed("path_device", 0, 0, b"flash:/image.bin");
}

#[test]
#[ignore = "regenerates the committed seed corpus"]
fn write_seeds() {
    write_vt_parser_seeds();
    write_grid_ops_seeds();
    write_scp_parser_seeds();
}

/// Feeds every file in `dir` to `run`.
fn replay(dir: &Path, run: fn(&[u8])) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut files = 0;
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_file() {
            run(&fs::read(&path).unwrap());
            files += 1;
        }
    }
    files
}

#[test]
fn every_cve_regression_has_a_current_seed() {
    for (n, (id, payload)) in cve_payloads::REGRESSIONS.iter().enumerate() {
        let name = regression_seed_name(n, id);
        let path = corpus_dir("vt_parser").join(&name);
        let seed = fs::read(&path).unwrap_or_else(|_| panic!("missing seed {name}"));
        assert_eq!(
            seed,
            regression_case(payload),
            "stale seed {name}: regenerate with write_seeds"
        );
    }
}

#[test]
fn corpus_and_regressions_replay_cleanly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut total = 0;
    for (target, run) in [
        ("vt_parser", vt_parser::run as fn(&[u8])),
        ("grid_ops", grid_ops::run as fn(&[u8])),
        ("scp_parser", scp_parser::run as fn(&[u8])),
    ] {
        let seeds = replay(&root.join("corpus").join(target), run);
        assert!(seeds > 0, "no seeds found for {target}");
        total += seeds + replay(&root.join("regressions").join(target), run);
    }
    assert!(total > 0);
}
