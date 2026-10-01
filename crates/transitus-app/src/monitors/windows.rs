//! Windows monitor enumeration (see `monitors`). The only `unsafe` code in this crate: three
//! Win32 calls with stack buffers they fill.
#![allow(unsafe_code)]

use std::mem::size_of;

use transitus_display::Monitor;
use windows_sys::Win32::Foundation::{LPARAM, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows_sys::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;
use windows_sys::core::BOOL;

/// The DPI of a 100 % monitor.
const BASE_DPI: f32 = 96.0;

pub fn monitors() -> Vec<Monitor> {
    let mut handles: Vec<HMONITOR> = Vec::new();
    // SAFETY: no DC and no clip rectangle enumerate every monitor; the callback only runs
    // during this call and `data` points at `handles`, which outlives it.
    let ok = unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(collect),
            &raw mut handles as LPARAM,
        )
    };
    if ok == 0 {
        tracing::warn!(error = %std::io::Error::last_os_error(), "monitors could not be listed");
    }
    handles.into_iter().filter_map(describe).collect()
}

/// `EnumDisplayMonitors` callback: collects the handle.
unsafe extern "system" fn collect(
    monitor: HMONITOR,
    _dc: HDC,
    _rect: *mut RECT,
    data: LPARAM,
) -> BOOL {
    // SAFETY: `data` is the `&mut Vec<HMONITOR>` passed by `monitors`, alive and not aliased
    // for the duration of the enumeration.
    let handles = unsafe { &mut *(data as *mut Vec<HMONITOR>) };
    handles.push(monitor);
    1
}

fn describe(monitor: HMONITOR) -> Option<Monitor> {
    // SAFETY: MONITORINFOEXW is plain data; all zeroes is a valid value.
    let mut info: MONITORINFOEXW = unsafe { std::mem::zeroed() };
    info.monitorInfo.cbSize = u32::try_from(size_of::<MONITORINFOEXW>()).ok()?;
    // SAFETY: `monitor` came from the enumeration; `info` is a MONITORINFOEXW with its size
    // set, which GetMonitorInfoW accepts through a MONITORINFO pointer.
    let ok = unsafe { GetMonitorInfoW(monitor, (&raw mut info).cast::<MONITORINFO>()) };
    if ok == 0 {
        return None;
    }
    let (mut dpi_x, mut dpi_y) = (0u32, 0u32);
    // SAFETY: valid monitor handle and two out-parameters on the stack.
    let result = unsafe { GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) };
    let scale = if result >= 0 && dpi_x > 0 {
        dpi_x as f32 / BASE_DPI
    } else {
        1.0
    };
    let rect = info.monitorInfo.rcMonitor;
    let name_len = info
        .szDevice
        .iter()
        .position(|c| *c == 0)
        .unwrap_or(info.szDevice.len());
    Some(Monitor {
        name: String::from_utf16_lossy(&info.szDevice[..name_len]),
        x: rect.left,
        y: rect.top,
        width: u32::try_from(rect.right - rect.left).ok()?,
        height: u32::try_from(rect.bottom - rect.top).ok()?,
        scale,
        primary: info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY != 0,
    })
}
