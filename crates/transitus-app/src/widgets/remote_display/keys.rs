//! iced keyboard and mouse types to `transitus_display` input types. Only this file changes
//! when iced renames a key; the mapping rules live in `transitus_display::input`.

use iced::keyboard::key::{Code, NativeCode, Physical};
use iced::keyboard::{self, Key};
use iced::mouse;
use transitus_display::{Modifiers, PointerButton, Scancode, WheelDelta};

/// The PS/2 set 1 scancode of a physical key. Unmapped keys fall back to the Windows native
/// scancode when there is one; otherwise the key travels as text only.
pub fn scancode(physical: &Physical) -> Option<Scancode> {
    match physical {
        Physical::Code(code) => from_code(*code),
        // winit's Windows scancodes carry the 0xE0 prefix in the high byte.
        Physical::Unidentified(NativeCode::Windows(native)) => {
            let [high, low] = native.to_be_bytes();
            match high {
                0 => Some(Scancode::new(low)),
                0xE0 => Some(Scancode::extended(low)),
                _ => None,
            }
        }
        Physical::Unidentified(_) => None,
    }
}

/// The single character a key typed, preferring the key with Shift but without Ctrl applied
/// (so Ctrl+C carries `c`); control characters are not text.
pub fn text(modified_key: &Key, typed: Option<&str>) -> Option<char> {
    let single = |s: &str| {
        let mut chars = s.chars();
        chars
            .next()
            .filter(|c| chars.next().is_none() && !c.is_control())
    };
    match modified_key {
        Key::Character(s) => single(s),
        _ => typed.and_then(single),
    }
}

/// Whether the logical key is AltGraph, which the physical key (Right Alt on Linux) cannot say.
pub fn is_altgraph(key: &Key) -> bool {
    *key == Key::Named(keyboard::key::Named::AltGraph)
}

pub fn modifiers(modifiers: keyboard::Modifiers) -> Modifiers {
    Modifiers {
        shift: modifiers.shift(),
        control: modifiers.control(),
        alt: modifiers.alt(),
        logo: modifiers.logo(),
    }
}

pub fn button(button: mouse::Button) -> Option<PointerButton> {
    match button {
        mouse::Button::Left => Some(PointerButton::Left),
        mouse::Button::Right => Some(PointerButton::Right),
        mouse::Button::Middle => Some(PointerButton::Middle),
        mouse::Button::Back => Some(PointerButton::Back),
        mouse::Button::Forward => Some(PointerButton::Forward),
        mouse::Button::Other(_) => None,
    }
}

pub fn wheel(delta: mouse::ScrollDelta) -> WheelDelta {
    match delta {
        mouse::ScrollDelta::Lines { x, y } => WheelDelta::Lines { x, y },
        mouse::ScrollDelta::Pixels { x, y } => WheelDelta::Pixels { x, y },
    }
}

fn from_code(code: Code) -> Option<Scancode> {
    let n = Scancode::new;
    let e = Scancode::extended;
    Some(match code {
        Code::Escape => n(0x01),
        Code::Digit1 => n(0x02),
        Code::Digit2 => n(0x03),
        Code::Digit3 => n(0x04),
        Code::Digit4 => n(0x05),
        Code::Digit5 => n(0x06),
        Code::Digit6 => n(0x07),
        Code::Digit7 => n(0x08),
        Code::Digit8 => n(0x09),
        Code::Digit9 => n(0x0A),
        Code::Digit0 => n(0x0B),
        Code::Minus => n(0x0C),
        Code::Equal => n(0x0D),
        Code::Backspace => n(0x0E),
        Code::Tab => n(0x0F),
        Code::KeyQ => n(0x10),
        Code::KeyW => n(0x11),
        Code::KeyE => n(0x12),
        Code::KeyR => n(0x13),
        Code::KeyT => n(0x14),
        Code::KeyY => n(0x15),
        Code::KeyU => n(0x16),
        Code::KeyI => n(0x17),
        Code::KeyO => n(0x18),
        Code::KeyP => n(0x19),
        Code::BracketLeft => n(0x1A),
        Code::BracketRight => n(0x1B),
        Code::Enter => n(0x1C),
        Code::ControlLeft => Scancode::CONTROL_LEFT,
        Code::KeyA => n(0x1E),
        Code::KeyS => n(0x1F),
        Code::KeyD => n(0x20),
        Code::KeyF => n(0x21),
        Code::KeyG => n(0x22),
        Code::KeyH => n(0x23),
        Code::KeyJ => n(0x24),
        Code::KeyK => n(0x25),
        Code::KeyL => n(0x26),
        Code::Semicolon => n(0x27),
        Code::Quote => n(0x28),
        Code::Backquote => n(0x29),
        Code::ShiftLeft => Scancode::SHIFT_LEFT,
        Code::Backslash => n(0x2B),
        Code::KeyZ => n(0x2C),
        Code::KeyX => n(0x2D),
        Code::KeyC => n(0x2E),
        Code::KeyV => n(0x2F),
        Code::KeyB => n(0x30),
        Code::KeyN => n(0x31),
        Code::KeyM => n(0x32),
        Code::Comma => n(0x33),
        Code::Period => n(0x34),
        Code::Slash => n(0x35),
        Code::ShiftRight => Scancode::SHIFT_RIGHT,
        Code::NumpadMultiply => n(0x37),
        Code::AltLeft => Scancode::ALT_LEFT,
        Code::Space => n(0x39),
        Code::CapsLock => n(0x3A),
        Code::F1 => n(0x3B),
        Code::F2 => n(0x3C),
        Code::F3 => n(0x3D),
        Code::F4 => n(0x3E),
        Code::F5 => n(0x3F),
        Code::F6 => n(0x40),
        Code::F7 => n(0x41),
        Code::F8 => n(0x42),
        Code::F9 => n(0x43),
        Code::F10 => n(0x44),
        Code::NumLock => n(0x45),
        Code::ScrollLock => n(0x46),
        Code::Numpad7 => n(0x47),
        Code::Numpad8 => n(0x48),
        Code::Numpad9 => n(0x49),
        Code::NumpadSubtract => n(0x4A),
        Code::Numpad4 => n(0x4B),
        Code::Numpad5 => n(0x4C),
        Code::Numpad6 => n(0x4D),
        Code::NumpadAdd => n(0x4E),
        Code::Numpad1 => n(0x4F),
        Code::Numpad2 => n(0x50),
        Code::Numpad3 => n(0x51),
        Code::Numpad0 => n(0x52),
        Code::NumpadDecimal => n(0x53),
        Code::IntlBackslash => n(0x56),
        Code::F11 => n(0x57),
        Code::F12 => n(0x58),
        Code::NumpadEqual => n(0x59),
        Code::KanaMode => n(0x70),
        Code::Lang2 => n(0x71),
        Code::Lang1 => n(0x72),
        Code::IntlRo => n(0x73),
        Code::Convert => n(0x79),
        Code::NonConvert => n(0x7B),
        Code::IntlYen => n(0x7D),
        Code::NumpadComma => n(0x7E),
        Code::NumpadEnter => e(0x1C),
        Code::ControlRight => Scancode::CONTROL_RIGHT,
        Code::NumpadDivide => e(0x35),
        Code::PrintScreen => e(0x37),
        Code::AltRight => Scancode::ALT_RIGHT,
        Code::Home => e(0x47),
        Code::ArrowUp => e(0x48),
        Code::PageUp => e(0x49),
        Code::ArrowLeft => e(0x4B),
        Code::ArrowRight => e(0x4D),
        Code::End => e(0x4F),
        Code::ArrowDown => e(0x50),
        Code::PageDown => e(0x51),
        Code::Insert => e(0x52),
        Code::Delete => e(0x53),
        Code::SuperLeft | Code::Meta => Scancode::SUPER_LEFT,
        Code::SuperRight => Scancode::SUPER_RIGHT,
        Code::ContextMenu => e(0x5D),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_to_set_one_scancodes() {
        let code = |c| scancode(&Physical::Code(c));
        assert_eq!(code(Code::KeyA), Some(Scancode::new(0x1E)));
        assert_eq!(code(Code::Enter), Some(Scancode::new(0x1C)));
        assert_eq!(code(Code::NumpadEnter), Some(Scancode::extended(0x1C)));
        assert_eq!(code(Code::ArrowLeft), Some(Scancode::extended(0x4B)));
        assert_eq!(code(Code::Numpad4), Some(Scancode::new(0x4B)));
        assert_eq!(code(Code::AltRight), Some(Scancode::ALT_RIGHT));
        assert_eq!(code(Code::F35), None);
        let native = |n| scancode(&Physical::Unidentified(NativeCode::Windows(n)));
        assert_eq!(native(0xE05D), Some(Scancode::extended(0x5D)));
        assert_eq!(native(0x0059), Some(Scancode::new(0x59)));
        assert_eq!(native(0xE11D), None);
    }

    #[test]
    fn text_is_one_printable_character() {
        let character = |s: &str| Key::Character(s.into());
        assert_eq!(text(&character("c"), Some("\u{3}")), Some('c'), "Ctrl+C");
        assert_eq!(text(&character("A"), Some("A")), Some('A'));
        let enter = Key::Named(keyboard::key::Named::Enter);
        assert_eq!(text(&enter, Some("\r")), None);
        assert_eq!(text(&Key::Unidentified, Some("é")), Some('é'));
        assert_eq!(text(&Key::Unidentified, Some("ab")), None);
    }
}
