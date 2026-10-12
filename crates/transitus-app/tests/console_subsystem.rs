//! On Windows `transitus.exe` is a GUI-subsystem program (no console window from Explorer), and
//! the flags that print still reach a redirected stdout with their exit code.

use std::process::Command;

const GUI: &str = env!("CARGO_BIN_EXE_transitus");

/// `IMAGE_SUBSYSTEM_WINDOWS_GUI` and `IMAGE_SUBSYSTEM_WINDOWS_CUI`.
const SUBSYSTEM_GUI: u16 = 2;
const SUBSYSTEM_CONSOLE: u16 = 3;

/// The `Subsystem` field of the optional header, at the same offset in PE32 and PE32+.
fn pe_subsystem(image: &[u8]) -> u16 {
    let at = |offset: usize, len: usize| &image[offset..offset + len];
    let pe_header = u32::from_le_bytes(at(0x3c, 4).try_into().expect("4 bytes")) as usize;
    assert_eq!(at(pe_header, 4), b"PE\0\0", "not a PE image");
    // PE signature (4) + file header (20) + 68 bytes into the optional header.
    let subsystem = pe_header + 4 + 20 + 68;
    u16::from_le_bytes(at(subsystem, 2).try_into().expect("2 bytes"))
}

#[test]
fn the_windows_binary_is_a_gui_program_and_other_platforms_stay_console_programs() {
    if !cfg!(windows) {
        return;
    }
    let image = std::fs::read(GUI).expect("the built binary");

    assert_eq!(pe_subsystem(&image), SUBSYSTEM_GUI);
    assert_ne!(pe_subsystem(&image), SUBSYSTEM_CONSOLE);
}

#[test]
fn version_reaches_redirected_output_with_exit_code_zero() {
    let out = Command::new(GUI)
        .arg("--version")
        .output()
        .expect("transitus runs");

    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        transitus_core::build_info::version_line()
    );
}
