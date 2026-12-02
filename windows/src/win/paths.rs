use std::env;
use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;

use windows_sys::core::GUID;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_RoamingAppData, SHGetKnownFolderPath,
};

const APP_SUBDIR: &str = "VPN Director Tray";

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub machine_config: PathBuf,
    pub user_config: PathBuf,
    pub log_file: PathBuf,
}

fn known_folder(folder_id: *const GUID) -> Option<PathBuf> {
    let mut raw: *mut u16 = ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, ptr::null_mut(), &mut raw) };
    if raw.is_null() {
        return None;
    }
    let result = if hr >= 0 {
        let slice = unsafe {
            let mut len = 0usize;
            while *raw.add(len) != 0 {
                len += 1;
            }
            std::slice::from_raw_parts(raw, len)
        };
        Some(PathBuf::from(OsString::from_wide(slice)))
    } else {
        None
    };
    unsafe {
        CoTaskMemFree(raw as *const c_void);
    }
    result
}

pub fn resolve_app_paths() -> AppPaths {
    let machine_base = known_folder(&FOLDERID_ProgramData)
        .or_else(|| env::var_os("ProgramData").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let roaming_base = known_folder(&FOLDERID_RoamingAppData)
        .or_else(|| env::var_os("APPDATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let local_base = known_folder(&FOLDERID_LocalAppData)
        .or_else(|| env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .unwrap_or_else(|| roaming_base.clone());

    AppPaths {
        machine_config: machine_base.join(APP_SUBDIR).join("config.json"),
        user_config: roaming_base.join(APP_SUBDIR).join("config.json"),
        log_file: local_base.join(APP_SUBDIR).join("tray.log"),
    }
}
