use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguagePref {
    #[default]
    Auto,
    Ru,
    En,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Ru,
    En,
}

#[derive(Debug, Clone, Copy)]
pub struct Strings {
    pub app_title: &'static str,
    pub status_loading: &'static str,
    pub status_busy: &'static str,
    pub status_active_prefix: &'static str,
    pub status_paused_prefix: &'static str,
    pub status_failover_word: &'static str,
    pub status_tunnel_down_prefix: &'static str,
    pub status_tunnel_down_suffix: &'static str,
    pub status_router_stopped: &'static str,
    pub status_not_allowed_prefix: &'static str,
    pub status_ipv4_required: &'static str,
    pub status_cert_changed: &'static str,
    pub status_offline: &'static str,
    pub menu_disable_vpn: &'static str,
    pub menu_enable_vpn: &'static str,
    pub menu_trust_cert: &'static str,
    pub menu_refresh: &'static str,
    pub menu_router_addr: &'static str,
    pub menu_language: &'static str,
    pub menu_lang_auto: &'static str,
    pub menu_lang_ru: &'static str,
    pub menu_lang_en: &'static str,
    pub menu_exit: &'static str,
    pub down_suffix: &'static str,
    pub dialog_router_title: &'static str,
    pub dialog_router_prompt: &'static str,
    pub dialog_router_default_prefix: &'static str,
    pub dialog_router_auto_none: &'static str,
    pub dialog_router_invalid: &'static str,
    pub dialog_ok: &'static str,
    pub dialog_cancel: &'static str,
    pub confirm_down_title: &'static str,
    pub confirm_down_prefix: &'static str,
    pub confirm_down_suffix: &'static str,
    pub confirm_cert_title: &'static str,
    pub confirm_cert_intro: &'static str,
    pub confirm_cert_old_label: &'static str,
    pub confirm_cert_new_label: &'static str,
    pub confirm_cert_question: &'static str,
    pub error_title: &'static str,
}

static RU: Strings = Strings {
    app_title: "VPN Director",
    status_loading: "Подключение к роутеру…",
    status_busy: "Применение изменений…",
    status_active_prefix: "VPN включён",
    status_paused_prefix: "VPN выключен",
    status_failover_word: "failover",
    status_tunnel_down_prefix: "Туннель",
    status_tunnel_down_suffix: "не работает (трафик заблокирован)",
    status_router_stopped: "VPN Director остановлен на роутере",
    status_not_allowed_prefix: "Управление не разрешено",
    status_ipv4_required: "Требуется подключение по IPv4",
    status_cert_changed: "Сертификат роутера изменился",
    status_offline: "Нет связи с роутером",
    menu_disable_vpn: "Выключить VPN",
    menu_enable_vpn: "Включить VPN",
    menu_trust_cert: "Принять новый сертификат…",
    menu_refresh: "Обновить",
    menu_router_addr: "Адрес роутера…",
    menu_language: "Язык",
    menu_lang_auto: "Авто (Windows)",
    menu_lang_ru: "Русский",
    menu_lang_en: "English",
    menu_exit: "Выход",
    down_suffix: "(down)",
    dialog_router_title: "Адрес роутера — VPN Director",
    dialog_router_prompt: "Адрес роутера (пусто — автоопределение):",
    dialog_router_default_prefix: "По умолчанию:",
    dialog_router_auto_none: "шлюз не найден",
    dialog_router_invalid: "Неверный адрес роутера. Укажите IPv4 или хост (например, 192.168.1.1:8444).",
    dialog_ok: "OK",
    dialog_cancel: "Отмена",
    confirm_down_title: "Туннель не работает — VPN Director",
    confirm_down_prefix: "Туннель",
    confirm_down_suffix: "сейчас отключён. Пока он не поднимется, Tunnel Director блокирует трафик этого ПК (исключения продолжат идти напрямую). Переключить всё равно?",
    confirm_cert_title: "Сертификат роутера изменился — VPN Director",
    confirm_cert_intro: "TLS-сертификат роутера изменился:",
    confirm_cert_old_label: "Прежний SHA-256:",
    confirm_cert_new_label: "Новый SHA-256:",
    confirm_cert_question: "Доверять новому сертификату?",
    error_title: "Ошибка — VPN Director",
};

static EN: Strings = Strings {
    app_title: "VPN Director",
    status_loading: "Connecting to router…",
    status_busy: "Applying changes…",
    status_active_prefix: "VPN active",
    status_paused_prefix: "VPN paused",
    status_failover_word: "failover",
    status_tunnel_down_prefix: "Tunnel",
    status_tunnel_down_suffix: "is down (traffic blocked)",
    status_router_stopped: "VPN Director stopped on router",
    status_not_allowed_prefix: "Not allowed on router",
    status_ipv4_required: "IPv4 connection required",
    status_cert_changed: "Router certificate changed",
    status_offline: "Router unreachable",
    menu_disable_vpn: "Disable VPN",
    menu_enable_vpn: "Enable VPN",
    menu_trust_cert: "Trust new certificate…",
    menu_refresh: "Refresh",
    menu_router_addr: "Router address…",
    menu_language: "Language",
    menu_lang_auto: "Auto (Windows)",
    menu_lang_ru: "Русский",
    menu_lang_en: "English",
    menu_exit: "Exit",
    down_suffix: "(down)",
    dialog_router_title: "Router Address — VPN Director",
    dialog_router_prompt: "Router address (leave blank to auto-detect):",
    dialog_router_default_prefix: "Default:",
    dialog_router_auto_none: "gateway not found",
    dialog_router_invalid: "Invalid router address. Enter an IPv4 address or host (e.g. 192.168.1.1:8444).",
    dialog_ok: "OK",
    dialog_cancel: "Cancel",
    confirm_down_title: "Tunnel Is Down — VPN Director",
    confirm_down_prefix: "Tunnel",
    confirm_down_suffix: "is currently down. Until it comes up, Tunnel Director blocks this PC's traffic (excluded destinations still go direct). Switch anyway?",
    confirm_cert_title: "Router Certificate Changed — VPN Director",
    confirm_cert_intro: "The router TLS certificate has changed:",
    confirm_cert_old_label: "Previous SHA-256:",
    confirm_cert_new_label: "New SHA-256:",
    confirm_cert_question: "Trust the new certificate?",
    error_title: "Error — VPN Director",
};

pub fn resolve_lang(pref: LanguagePref, os_lang: Lang) -> Lang {
    match pref {
        LanguagePref::Auto => os_lang,
        LanguagePref::Ru => Lang::Ru,
        LanguagePref::En => Lang::En,
    }
}

pub fn strings(lang: Lang) -> &'static Strings {
    match lang {
        Lang::Ru => &RU,
        Lang::En => &EN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_lang_auto_and_overrides() {
        assert_eq!(resolve_lang(LanguagePref::Auto, Lang::Ru), Lang::Ru);
        assert_eq!(resolve_lang(LanguagePref::Auto, Lang::En), Lang::En);
        assert_eq!(resolve_lang(LanguagePref::Ru, Lang::En), Lang::Ru);
        assert_eq!(resolve_lang(LanguagePref::En, Lang::Ru), Lang::En);
    }

    #[test]
    fn strings_non_empty_for_both_languages() {
        let ru = strings(Lang::Ru);
        let en = strings(Lang::En);
        for (name, r, e) in [
            ("menu_disable_vpn", ru.menu_disable_vpn, en.menu_disable_vpn),
            ("menu_enable_vpn", ru.menu_enable_vpn, en.menu_enable_vpn),
            ("menu_refresh", ru.menu_refresh, en.menu_refresh),
            ("menu_router_addr", ru.menu_router_addr, en.menu_router_addr),
            ("menu_language", ru.menu_language, en.menu_language),
            ("menu_exit", ru.menu_exit, en.menu_exit),
            ("status_offline", ru.status_offline, en.status_offline),
            (
                "status_router_stopped",
                ru.status_router_stopped,
                en.status_router_stopped,
            ),
            (
                "dialog_router_title",
                ru.dialog_router_title,
                en.dialog_router_title,
            ),
            (
                "confirm_cert_title",
                ru.confirm_cert_title,
                en.confirm_cert_title,
            ),
        ] {
            assert!(!r.is_empty(), "ru.{name} empty");
            assert!(!e.is_empty(), "en.{name} empty");
            assert_ne!(r, e, "{name} should differ between RU and EN");
        }
    }
}
