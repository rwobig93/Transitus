//! A canned VT byte stream exercising the renderer: scrollback, the 16/256/true-color
//! palettes, SGR renditions, wide and combining clusters, emoji, an OSC 8 hyperlink and a
//! blinking cursor.
//!
//! Development aid only, never a product feature: compiled into debug builds and tests, and
//! fed into the interim workspace terminal when `TRANSITUS_DEV_TERMINAL_DEMO=1`.

/// Environment variable that enables the demo feed in debug builds.
#[cfg(debug_assertions)]
pub const ENV_VAR: &str = "TRANSITUS_DEV_TERMINAL_DEMO";

/// True when the demo feed was requested.
#[cfg(debug_assertions)]
pub fn enabled() -> bool {
    std::env::var_os(ENV_VAR).is_some_and(|value| value == "1")
}

/// The demo stream.
pub fn stream() -> Vec<u8> {
    let mut out = String::new();
    for line in 1..=60 {
        out.push_str(&format!("history line {line:03}\r\n"));
    }
    out.push_str("\x1b[2J\x1b[H\x1b[1mTransitus terminal renderer demo\x1b[0m\r\n\r\n");

    out.push_str("16 colors:  ");
    for i in 0..16 {
        out.push_str(&format!("\x1b[48;5;{i}m  "));
    }
    out.push_str("\x1b[0m\r\n256 colors: ");
    for i in (16..232).step_by(6) {
        out.push_str(&format!("\x1b[48;5;{i}m "));
    }
    out.push_str("\x1b[0m\r\ntrue color: ");
    for i in 0..48 {
        let v = i * 5;
        out.push_str(&format!("\x1b[48;2;{v};{};{}m ", 255 - v, v / 2));
    }
    out.push_str("\x1b[0m\r\n\r\n");

    out.push_str(
        "\x1b[1mbold\x1b[0m \x1b[3mitalic\x1b[0m \x1b[4munderline\x1b[0m \
         \x1b[9mstrike\x1b[0m \x1b[2mdim\x1b[0m \x1b[7minverse\x1b[0m \
         \x1b[1;3;4;31mall red\x1b[0m\r\n",
    );
    out.push_str("wide: 漢字かな 한국어 ＡＢＣ  combining: e\u{301} a\u{308}\u{304}\r\n");
    out.push_str(
        "emoji: 😀 👍🏽 👨\u{200d}👩\u{200d}👧 🇺🇸 \u{2764}\u{fe0f}  box: ┌─┬─┐ │ │ └─┴─┘\r\n",
    );
    out.push_str(
        "link: \x1b]8;;https://example.com/transitus\x1b\\example.com/transitus\x1b]8;;\x1b\\ \
         (hover shows the real target)\r\n\r\n",
    );
    out.push_str("\x1b[1 q$ ");
    out.into_bytes()
}
