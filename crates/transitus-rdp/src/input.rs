//! [`RemoteInputEvent`]s (already mapped by the display's `InputMapper`) as RDP fast-path input
//! events: keys by scancode, or as Unicode events when the platform gave no scancode; pointer
//! positions in desktop pixels; wheel movement in `WHEEL_DELTA` units (120 per notch).

use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::PointerFlags;
use ironrdp_pdu::input::mouse_x::PointerXFlags;
use ironrdp_pdu::input::{MousePdu, MouseXPdu};
use transitus_display::{KeyEvent, PointerButton, RemoteInputEvent};

/// Largest wheel step one mouse event carries (the field holds -256..=255).
const MAX_WHEEL_STEP: i32 = 240;

/// Encodes input for the fast-path input PDU.
#[derive(Debug, Default)]
pub struct InputEncoder;

impl InputEncoder {
    pub fn encode(events: &[RemoteInputEvent]) -> Vec<FastPathInputEvent> {
        let mut out = Vec::with_capacity(events.len());
        for event in events {
            match *event {
                RemoteInputEvent::Key(key) => key_events(key, &mut out),
                RemoteInputEvent::PointerMove { x, y } => {
                    out.push(mouse(PointerFlags::MOVE, 0, x, y));
                }
                RemoteInputEvent::PointerButton {
                    button,
                    pressed,
                    x,
                    y,
                } => out.push(button_event(button, pressed, x, y)),
                RemoteInputEvent::Wheel {
                    x,
                    y,
                    delta_x,
                    delta_y,
                } => {
                    wheel(PointerFlags::VERTICAL_WHEEL, delta_y, x, y, &mut out);
                    wheel(PointerFlags::HORIZONTAL_WHEEL, delta_x, x, y, &mut out);
                }
            }
        }
        out
    }
}

fn key_events(key: KeyEvent, out: &mut Vec<FastPathInputEvent>) {
    let release = if key.pressed {
        KeyboardFlags::empty()
    } else {
        KeyboardFlags::RELEASE
    };
    match (key.scancode, key.text) {
        (Some(scancode), _) => {
            let mut flags = release;
            if scancode.is_extended() {
                flags |= KeyboardFlags::EXTENDED;
            }
            out.push(FastPathInputEvent::KeyboardEvent(flags, scancode.code()));
        }
        (None, Some(text)) => {
            let mut units = [0; 2];
            for unit in text.encode_utf16(&mut units) {
                out.push(FastPathInputEvent::UnicodeKeyboardEvent(release, *unit));
            }
        }
        (None, None) => {}
    }
}

fn position(value: u32) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

fn mouse(flags: PointerFlags, wheel: i16, x: u32, y: u32) -> FastPathInputEvent {
    FastPathInputEvent::MouseEvent(MousePdu {
        flags,
        number_of_wheel_rotation_units: wheel,
        x_position: position(x),
        y_position: position(y),
    })
}

fn button_event(button: PointerButton, pressed: bool, x: u32, y: u32) -> FastPathInputEvent {
    let basic = match button {
        PointerButton::Left => Some(PointerFlags::LEFT_BUTTON),
        PointerButton::Right => Some(PointerFlags::RIGHT_BUTTON),
        PointerButton::Middle => Some(PointerFlags::MIDDLE_BUTTON_OR_WHEEL),
        PointerButton::Back | PointerButton::Forward => None,
    };
    match basic {
        Some(mut flags) => {
            if pressed {
                flags |= PointerFlags::DOWN;
            }
            mouse(flags, 0, x, y)
        }
        None => {
            let mut flags = if button == PointerButton::Back {
                PointerXFlags::BUTTON1
            } else {
                PointerXFlags::BUTTON2
            };
            if pressed {
                flags |= PointerXFlags::DOWN;
            }
            FastPathInputEvent::MouseEventEx(MouseXPdu {
                flags,
                x_position: position(x),
                y_position: position(y),
            })
        }
    }
}

/// One mouse event per step of at most [`MAX_WHEEL_STEP`] units; positive is up (vertical) or
/// right (horizontal).
fn wheel(axis: PointerFlags, delta: i32, x: u32, y: u32, out: &mut Vec<FastPathInputEvent>) {
    let mut left = delta;
    while left != 0 {
        let step = left.clamp(-MAX_WHEEL_STEP, MAX_WHEEL_STEP);
        left -= step;
        // `step` is within -240..=240.
        out.push(mouse(axis, i16::try_from(step).unwrap_or(0), x, y));
    }
}

#[cfg(test)]
mod tests {
    use transitus_display::Scancode;

    use super::*;

    fn key(scancode: Option<Scancode>, text: Option<char>, pressed: bool) -> RemoteInputEvent {
        RemoteInputEvent::Key(KeyEvent {
            scancode,
            text,
            pressed,
        })
    }

    #[test]
    fn keys_go_by_scancode_with_the_extended_and_release_flags() {
        let events = InputEncoder::encode(&[
            key(Some(Scancode::new(0x1E)), Some('a'), true),
            key(Some(Scancode::ALT_RIGHT), None, false),
        ]);
        assert_eq!(
            events,
            [
                FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1E),
                FastPathInputEvent::KeyboardEvent(
                    KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
                    0x38
                ),
            ]
        );
    }

    #[test]
    fn keys_without_a_scancode_go_as_unicode_including_surrogate_pairs() {
        let events =
            InputEncoder::encode(&[key(None, Some('é'), true), key(None, Some('😀'), false)]);
        assert_eq!(
            events,
            [
                FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), 0xE9),
                FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 0xD83D),
                FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 0xDE00),
            ]
        );
        assert!(InputEncoder::encode(&[key(None, None, true)]).is_empty());
    }

    #[test]
    fn pointer_buttons_map_to_basic_and_extended_mouse_events() {
        let events = InputEncoder::encode(&[
            RemoteInputEvent::PointerMove { x: 10, y: 70_000 },
            RemoteInputEvent::PointerButton {
                button: PointerButton::Right,
                pressed: true,
                x: 1,
                y: 2,
            },
            RemoteInputEvent::PointerButton {
                button: PointerButton::Forward,
                pressed: false,
                x: 1,
                y: 2,
            },
        ]);
        assert_eq!(
            events,
            [
                mouse(PointerFlags::MOVE, 0, 10, u32::from(u16::MAX)),
                mouse(PointerFlags::RIGHT_BUTTON | PointerFlags::DOWN, 0, 1, 2),
                FastPathInputEvent::MouseEventEx(MouseXPdu {
                    flags: PointerXFlags::BUTTON2,
                    x_position: 1,
                    y_position: 2,
                }),
            ]
        );
    }

    #[test]
    fn large_wheel_movements_are_split_into_encodable_steps() {
        let events = InputEncoder::encode(&[RemoteInputEvent::Wheel {
            x: 5,
            y: 6,
            delta_x: 120,
            delta_y: -600,
        }]);
        let steps: Vec<(PointerFlags, i16)> = events
            .iter()
            .map(|event| match event {
                FastPathInputEvent::MouseEvent(pdu) => {
                    (pdu.flags, pdu.number_of_wheel_rotation_units)
                }
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        let v = PointerFlags::VERTICAL_WHEEL;
        let h = PointerFlags::HORIZONTAL_WHEEL;
        assert_eq!(steps, [(v, -240), (v, -240), (v, -120), (h, 120)]);
    }
}
