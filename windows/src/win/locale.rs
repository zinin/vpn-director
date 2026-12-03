use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

use crate::i18n::Lang;
use crate::platform::lang_from_win_lcid;

pub fn detect_os_lang() -> Lang {
    let lcid = unsafe { GetUserDefaultUILanguage() };
    lang_from_win_lcid(lcid)
}
