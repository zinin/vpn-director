use std::ptr;

use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::EM_SETSEL;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DialogBoxIndirectParamW, EndDialog, GetDlgItem, GetDlgItemTextW, GetWindowLongPtrW,
    MessageBoxW, SendMessageW, SetDlgItemTextW, SetWindowLongPtrW, BS_DEFPUSHBUTTON, BS_PUSHBUTTON,
    DLGTEMPLATE, DS_CENTER, DS_MODALFRAME, DS_SETFONT, ES_AUTOHSCROLL, GWLP_USERDATA, IDCANCEL,
    IDOK, IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_TOPMOST,
    MB_YESNO, WM_COMMAND, WM_INITDIALOG, WS_BORDER, WS_CAPTION, WS_CHILD, WS_POPUP, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE,
};

use crate::config::parse_router_addr;
use crate::i18n::Strings;
use crate::tofu::format_fingerprint;

const IDC_PROMPT_LABEL: u16 = 100;
const IDC_DEFAULT_LABEL: u16 = 101;
const IDC_ROUTER_EDIT: u16 = 102;

const CLASS_BUTTON: u16 = 0x0080;
const CLASS_EDIT: u16 = 0x0081;
const CLASS_STATIC: u16 = 0x0082;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn push_u32(buf: &mut Vec<u16>, v: u32) {
    buf.push((v & 0xFFFF) as u16);
    buf.push((v >> 16) as u16);
}

fn push_wide(buf: &mut Vec<u16>, s: &str) {
    buf.extend(s.encode_utf16());
    buf.push(0);
}

fn align_dword(buf: &mut Vec<u16>) {
    if (buf.len() & 1) != 0 {
        buf.push(0);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_item(
    buf: &mut Vec<u16>,
    style: u32,
    ex_style: u32,
    x: i16,
    y: i16,
    cx: i16,
    cy: i16,
    id: u16,
    class_atom: u16,
    text: &str,
) {
    align_dword(buf);
    push_u32(buf, style);
    push_u32(buf, ex_style);
    buf.push(x as u16);
    buf.push(y as u16);
    buf.push(cx as u16);
    buf.push(cy as u16);
    buf.push(id);
    // Window class specified by atom ordinal [0xFFFF, class_atom].
    buf.push(0xFFFF);
    buf.push(class_atom);
    push_wide(buf, text);
    // Extra creation data length = 0.
    buf.push(0);
}

fn pack_aligned_template(words: &[u16]) -> Vec<u32> {
    let mut out = Vec::with_capacity(words.len().div_ceil(2));
    let mut i = 0;
    while i < words.len() {
        let lo = u32::from(words[i]);
        let hi = if i + 1 < words.len() {
            u32::from(words[i + 1])
        } else {
            0
        };
        out.push(lo | (hi << 16));
        i += 2;
    }
    out
}

fn build_router_dialog_template(default_display: &str, strings: &Strings) -> Vec<u32> {
    let mut words = Vec::<u16>::with_capacity(256);

    let dlg_style = WS_POPUP
        | WS_CAPTION
        | WS_SYSMENU
        | (DS_MODALFRAME as u32)
        | (DS_CENTER as u32)
        | (DS_SETFONT as u32);
    push_u32(&mut words, dlg_style);
    push_u32(&mut words, 0); // dwExtendedStyle
    words.push(5); // cdit (5 controls)
    words.push(0); // x
    words.push(0); // y
    words.push(230); // cx
    words.push(92); // cy

    // Menu = none, Class = default dialog class.
    words.push(0);
    words.push(0);
    push_wide(&mut words, strings.dialog_router_title);

    // Font (because DS_SETFONT is set): 9pt Segoe UI.
    words.push(9);
    push_wide(&mut words, "Segoe UI");

    let default_line = format!(
        "{} {}",
        strings.dialog_router_default_prefix, default_display
    );

    // 1. Prompt static label
    push_item(
        &mut words,
        WS_CHILD | WS_VISIBLE,
        0,
        10,
        10,
        210,
        12,
        IDC_PROMPT_LABEL,
        CLASS_STATIC,
        strings.dialog_router_prompt,
    );

    // 2. Default address info static label
    push_item(
        &mut words,
        WS_CHILD | WS_VISIBLE,
        0,
        10,
        24,
        210,
        12,
        IDC_DEFAULT_LABEL,
        CLASS_STATIC,
        &default_line,
    );

    // 3. Edit box (first WS_TABSTOP so Windows focuses it automatically on init)
    push_item(
        &mut words,
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | (ES_AUTOHSCROLL as u32),
        0,
        10,
        40,
        210,
        14,
        IDC_ROUTER_EDIT,
        CLASS_EDIT,
        "",
    );

    // 4. OK button
    push_item(
        &mut words,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_DEFPUSHBUTTON as u32),
        0,
        114,
        66,
        50,
        16,
        IDOK as u16,
        CLASS_BUTTON,
        strings.dialog_ok,
    );

    // 5. Cancel button
    push_item(
        &mut words,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        0,
        170,
        66,
        50,
        16,
        IDCANCEL as u16,
        CLASS_BUTTON,
        strings.dialog_cancel,
    );

    pack_aligned_template(&words)
}

struct RouterDialogState<'a> {
    initial: &'a str,
    strings: &'a Strings,
    result: Option<String>,
}

unsafe extern "system" fn router_dialog_proc(
    hdlg: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    match msg {
        WM_INITDIALOG => {
            SetWindowLongPtrW(hdlg, GWLP_USERDATA, lparam);
            if lparam != 0 {
                let state = &*(lparam as *const RouterDialogState<'_>);
                let initial_w = to_wide(state.initial);
                SetDlgItemTextW(hdlg, i32::from(IDC_ROUTER_EDIT), initial_w.as_ptr());
                let edit = GetDlgItem(hdlg, i32::from(IDC_ROUTER_EDIT));
                if !edit.is_null() {
                    SendMessageW(edit, EM_SETSEL, 0, -1);
                }
            }
            1
        }
        WM_COMMAND => {
            let cmd = (wparam & 0xFFFF) as i32;
            if cmd == IDOK {
                let ptr = GetWindowLongPtrW(hdlg, GWLP_USERDATA) as *mut RouterDialogState<'_>;
                if !ptr.is_null() {
                    let strings = (*ptr).strings;
                    let mut buf = [0u16; 512];
                    let len = GetDlgItemTextW(
                        hdlg,
                        i32::from(IDC_ROUTER_EDIT),
                        buf.as_mut_ptr(),
                        buf.len() as i32,
                    ) as usize;
                    let text = String::from_utf16_lossy(&buf[..len.min(buf.len())]);
                    let trimmed = text.trim();
                    if !trimmed.is_empty() && parse_router_addr(trimmed).is_err() {
                        let msg_w = to_wide(strings.dialog_router_invalid);
                        let title_w = to_wide(strings.error_title);
                        MessageBoxW(hdlg, msg_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONERROR);
                        return 1;
                    }
                    (*ptr).result = Some(trimmed.to_string());
                }
                EndDialog(hdlg, IDOK as isize);
                return 1;
            }
            if cmd == IDCANCEL {
                EndDialog(hdlg, IDCANCEL as isize);
                return 1;
            }
            0
        }
        _ => 0,
    }
}

pub(crate) fn show_router_address_dialog(
    parent: HWND,
    current_override: &str,
    default_display: &str,
    strings: &Strings,
) -> Option<String> {
    let template = build_router_dialog_template(default_display, strings);
    let mut state = RouterDialogState {
        initial: current_override,
        strings,
        result: None,
    };
    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
    let ret = unsafe {
        DialogBoxIndirectParamW(
            hinstance,
            template.as_ptr() as *const DLGTEMPLATE,
            parent,
            Some(router_dialog_proc),
            (&mut state as *mut RouterDialogState<'_>) as LPARAM,
        )
    };
    if ret == IDOK as isize {
        state.result
    } else {
        None
    }
}

pub(crate) fn confirm_down_tunnel(parent: HWND, route_id: &str, strings: &Strings) -> bool {
    let body = format!(
        "{} {} {}",
        strings.confirm_down_prefix, route_id, strings.confirm_down_suffix
    );
    let body_w = to_wide(&body);
    let title_w = to_wide(strings.confirm_down_title);
    let res = unsafe {
        MessageBoxW(
            parent,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND,
        )
    };
    res == IDYES
}

pub(crate) fn confirm_cert_change(
    parent: HWND,
    host: &str,
    expected: &str,
    actual: &str,
    strings: &Strings,
) -> bool {
    let body = format!(
        "{} ({host})\n\n{}\n{}\n\n{}\n{}\n\n{}",
        strings.confirm_cert_intro,
        strings.confirm_cert_old_label,
        format_fingerprint(expected),
        strings.confirm_cert_new_label,
        format_fingerprint(actual),
        strings.confirm_cert_question,
    );
    let body_w = to_wide(&body);
    let title_w = to_wide(strings.confirm_cert_title);
    let res = unsafe {
        MessageBoxW(
            parent,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND,
        )
    };
    res == IDYES
}

pub(crate) fn show_error_box(parent: HWND, message: &str, strings: &Strings) {
    let body_w = to_wide(message);
    let title_w = to_wide(strings.error_title);
    unsafe {
        MessageBoxW(
            parent,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST,
        );
    }
}
