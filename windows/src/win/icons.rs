use std::ptr;

use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, DestroyIcon, GetSystemMetrics, HICON, SM_CXSMICON, SM_CYSMICON,
};

use crate::platform::select_ico_entry;
use crate::state::TrayIconKind;

const GREEN_ICO: &[u8] = include_bytes!("../../assets/green.ico");
const GREY_ICO: &[u8] = include_bytes!("../../assets/grey.ico");
const AMBER_ICO: &[u8] = include_bytes!("../../assets/amber.ico");
const RED_ICO: &[u8] = include_bytes!("../../assets/red.ico");

const ICON_RESOURCE_VERSION: u32 = 0x0003_0000;

fn load_icon(ico: &[u8], cx: i32, cy: i32) -> HICON {
    let desired = cx.max(cy).max(16) as u32;
    let Some(payload) = select_ico_entry(ico, desired) else {
        return ptr::null_mut();
    };
    if payload.is_empty() {
        return ptr::null_mut();
    }
    let Ok(len) = u32::try_from(payload.len()) else {
        return ptr::null_mut();
    };
    // CreateIconFromResourceEx requires a DWORD-aligned buffer; ICO frames
    // inside `include_bytes!` may start at unaligned offsets.
    let mut aligned = vec![0u32; payload.len().div_ceil(4)];
    unsafe {
        ptr::copy_nonoverlapping(
            payload.as_ptr(),
            aligned.as_mut_ptr().cast::<u8>(),
            payload.len(),
        );
        CreateIconFromResourceEx(
            aligned.as_ptr().cast::<u8>(),
            len,
            1,
            ICON_RESOURCE_VERSION,
            cx,
            cy,
            0,
        )
    }
}

pub struct TrayIcons {
    green: HICON,
    grey: HICON,
    amber: HICON,
    red: HICON,
}

impl TrayIcons {
    pub fn load() -> Self {
        let cx = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
        let cy = unsafe { GetSystemMetrics(SM_CYSMICON) }.max(16);
        Self {
            green: load_icon(GREEN_ICO, cx, cy),
            grey: load_icon(GREY_ICO, cx, cy),
            amber: load_icon(AMBER_ICO, cx, cy),
            red: load_icon(RED_ICO, cx, cy),
        }
    }

    pub fn get(&self, kind: TrayIconKind) -> HICON {
        match kind {
            TrayIconKind::Green => self.green,
            TrayIconKind::Grey => self.grey,
            TrayIconKind::Amber => self.amber,
            TrayIconKind::Red => self.red,
        }
    }
}

impl Drop for TrayIcons {
    fn drop(&mut self) {
        for icon in [self.green, self.grey, self.amber, self.red] {
            if !icon.is_null() {
                unsafe {
                    DestroyIcon(icon);
                }
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn load_icon_creates_valid_hicon_for_all_icons_and_sizes() {
        for (name, ico) in [
            ("green", GREEN_ICO),
            ("grey", GREY_ICO),
            ("amber", AMBER_ICO),
            ("red", RED_ICO),
        ] {
            for size in [16, 32] {
                let hicon = load_icon(ico, size, size);
                assert!(
                    !hicon.is_null(),
                    "failed to load {name} icon at {size}x{size}"
                );
                unsafe {
                    DestroyIcon(hicon);
                }
            }
        }
    }
}
