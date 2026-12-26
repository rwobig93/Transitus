//! Reusable custom widgets. Each widget lives in its own module, declared with one line here.

pub mod accent_dot;
pub mod action_bar;
pub mod algorithm_checklist;
pub mod annotated;
pub mod chord_guard;
pub mod color_field;
pub mod color_picker;
pub mod connect_bar;
pub mod connecting;
pub mod context_menu;
pub mod delegate;
pub mod failure_panel;
pub mod field_filter;
pub mod filter_select;
pub mod focus_ops;
pub mod focus_report;
pub mod gpu_probe;
pub mod hold_reveal;
pub mod hover_row;
pub mod icon;
pub mod key_button;
pub mod key_check;
pub mod key_hook;
pub mod key_select;
pub mod key_value_rows;
pub mod keyed_rows;
pub mod list_editor;
#[cfg_attr(
    not(test),
    allow(dead_code, unused_imports, reason = "no window uses it yet")
)]
pub mod markdown;
pub mod menu_key;
pub mod named_button;
pub mod pane_keys;
pub mod passthrough;
#[cfg(test)]
mod plain_buttons;
pub mod press_away;
pub mod progress_ring;
pub mod protocol_tag;
pub mod readonly_text;
pub mod remote_display;
pub mod resizable_text;
pub mod resize_grip;
pub mod script_hold;
pub mod section_card;
pub mod selection_cue;
pub mod shader_placeholder;
pub mod split;
pub mod tab_strip;
pub mod terminal;
pub mod text_measure;
pub mod tri_state;
pub mod ui;
