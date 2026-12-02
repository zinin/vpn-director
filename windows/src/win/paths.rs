use std::env;
use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_RoamingAppData, SHGetKnownFolderPath,
};

use crate::config::MachineConfig;

const APP_SUBDIR: &str = "VPN Director Tray";
const MACHINE_REG_SUBKEY: &str = r"SOFTWARE\VPN Director Tray";

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub user_config: PathBuf,
    pub log_file: PathBuf,
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let flags = RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY;

    let mut bytes: u32 = 0;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS || bytes == 0 {
        return None;
    }

    let units = (bytes as usize).div_ceil(2);
    let mut buf = vec![0u16; units];
    let mut out_bytes = u32::try_from(buf.len().checked_mul(2)?).ok()?;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            flags,
            ptr::null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut out_bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let written_units = ((out_bytes as usize) / 2).min(buf.len());
    let mut slice = &buf[..written_units];
    while slice.last() == Some(&0) {
        slice = &slice[..slice.len() - 1];
    }
    let text = String::from_utf16_lossy(slice);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(windows)]
pub fn load_machine_config_registry() -> MachineConfig {
    MachineConfig {
        router: read_hklm_string(MACHINE_REG_SUBKEY, "Router"),
        cert_sha256: read_hklm_string(MACHINE_REG_SUBKEY, "CertSha256"),
    }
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
    let roaming_base = known_folder(&FOLDERID_RoamingAppData)
        .or_else(|| env::var_os("APPDATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let local_base = known_folder(&FOLDERID_LocalAppData)
        .or_else(|| env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .unwrap_or_else(|| roaming_base.clone());

    AppPaths {
        user_config: roaming_base.join(APP_SUBDIR).join("config.json"),
        log_file: local_base.join(APP_SUBDIR).join("tray.log"),
    }
}
