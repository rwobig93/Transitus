//! G0-G3 character set designation and the DEC special graphics
//! (line-drawing) mapping.
//!
//! Hosts designate a set with `ESC ( F` (G0), `ESC ) F` (G1), `ESC * F` (G2)
//! or `ESC + F` (G3), invoke G0/G1 into GL with SI/SO and single-shift G2/G3
//! with `ESC N`/`ESC O`. Only the sets modern applications actually use are
//! mapped; any other designation falls back to ASCII.

/// A designatable 94-character set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Charset {
    /// US ASCII (`B`), the identity mapping.
    #[default]
    Ascii,
    /// DEC special graphics (`0`): box drawing and symbols for 0x5f-0x7e.
    DecSpecialGraphics,
    /// United Kingdom (`A`): `#` becomes `£`.
    Uk,
}

impl Charset {
    /// The set selected by a designation final byte; unknown sets map to
    /// ASCII so an unsupported designation cannot garble output.
    pub fn from_final(byte: u8) -> Self {
        match byte {
            b'0' => Self::DecSpecialGraphics,
            b'A' => Self::Uk,
            _ => Self::Ascii,
        }
    }

    /// Maps one printable character through this set.
    pub fn map(self, c: char) -> char {
        match self {
            Self::Ascii => c,
            Self::Uk if c == '#' => '£',
            Self::Uk => c,
            Self::DecSpecialGraphics => dec_special(c),
        }
    }
}

/// DEC special graphics for 0x5f-0x7e (VT100 User Guide table 3-9, Unicode
/// mappings as used by xterm).
fn dec_special(c: char) -> char {
    match c {
        '_' => '\u{00a0}',
        '`' => '◆',
        'a' => '▒',
        'b' => '␉',
        'c' => '␌',
        'd' => '␍',
        'e' => '␊',
        'f' => '°',
        'g' => '±',
        'h' => '␤',
        'i' => '␋',
        'j' => '┘',
        'k' => '┐',
        'l' => '┌',
        'm' => '└',
        'n' => '┼',
        'o' => '⎺',
        'p' => '⎻',
        'q' => '─',
        'r' => '⎼',
        's' => '⎽',
        't' => '├',
        'u' => '┤',
        'v' => '┴',
        'w' => '┬',
        'x' => '│',
        'y' => '≤',
        'z' => '≥',
        '{' => 'π',
        '|' => '≠',
        '}' => '£',
        '~' => '·',
        _ => c,
    }
}

/// Designated G0-G3 sets plus the GL invocation and any pending single
/// shift. Saved and restored with the cursor (DECSC/DECRC).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CharsetState {
    sets: [Charset; 4],
    gl: usize,
    single_shift: Option<usize>,
}

impl CharsetState {
    /// Designates `set` into slot `g` (0-3); out-of-range slots are ignored.
    pub fn designate(&mut self, g: usize, set: Charset) {
        if let Some(slot) = self.sets.get_mut(g) {
            *slot = set;
        }
    }

    /// Invokes G0 (SI) or G1 (SO) into GL.
    pub fn invoke(&mut self, g: usize) {
        if g < 2 {
            self.gl = g;
        }
    }

    /// Uses G2 (`ESC N`) or G3 (`ESC O`) for the next character only.
    pub fn single_shift(&mut self, g: usize) {
        if (2..4).contains(&g) {
            self.single_shift = Some(g);
        }
    }

    /// True when [`Self::map`] would return every character unchanged and
    /// consume nothing: no pending single shift and US ASCII in GL.
    #[inline(always)]
    pub fn is_identity(&self) -> bool {
        self.single_shift.is_none() && self.sets[self.gl] == Charset::Ascii
    }

    /// Maps a printable character through the active set, consuming any
    /// single shift.
    pub fn map(&mut self, c: char) -> char {
        let g = self.single_shift.take().unwrap_or(self.gl);
        if c.is_ascii() { self.sets[g].map(c) } else { c }
    }

    /// The set currently invoked into GL.
    pub fn active(&self) -> Charset {
        self.sets[self.gl]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dec_special_maps_line_drawing() {
        let set = Charset::DecSpecialGraphics;
        let mapped: String = "lqkxmj".chars().map(|c| set.map(c)).collect();
        assert_eq!(mapped, "┌─┐│└┘");
        assert_eq!(set.map('A'), 'A', "outside 0x5f-0x7e is unchanged");
    }

    #[test]
    fn shift_out_uses_g1_and_shift_in_returns_to_g0() {
        let mut state = CharsetState::default();
        state.designate(1, Charset::from_final(b'0'));
        assert_eq!(state.map('q'), 'q');
        state.invoke(1);
        assert_eq!(state.map('q'), '─');
        state.invoke(0);
        assert_eq!(state.map('q'), 'q');
    }

    #[test]
    fn single_shift_applies_once() {
        let mut state = CharsetState::default();
        state.designate(2, Charset::DecSpecialGraphics);
        state.single_shift(2);
        assert_eq!(state.map('x'), '│');
        assert_eq!(state.map('x'), 'x');
    }

    #[test]
    fn unknown_designation_and_slots_are_harmless() {
        let mut state = CharsetState::default();
        state.designate(9, Charset::Uk);
        state.invoke(3);
        state.single_shift(0);
        assert_eq!(Charset::from_final(b'%'), Charset::Ascii);
        assert_eq!(state.map('#'), '#');
        assert_eq!(Charset::Uk.map('#'), '£');
        assert_eq!(state.map('é'), 'é');
    }
}
