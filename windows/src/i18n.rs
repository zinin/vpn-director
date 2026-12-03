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
    pub error_rate_limited: &'static str,
    pub error_unexpected_server: &'static str,
    pub error_http_prefix: &'static str,
    pub error_no_router: &'static str,
    pub error_router_changed: &'static str,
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
    error_rate_limited: "Слишком много запросов, повторите чуть позже",
    error_unexpected_server: "По этому адресу отвечает не VPN Director",
    error_http_prefix: "Роутер вернул ошибку",
    error_no_router: "Адрес роутера не задан, и шлюз по умолчанию не найден",
    error_router_changed: "Адрес роутера изменился — откройте меню ещё раз",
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
    error_rate_limited: "Too many requests, try again shortly",
    error_unexpected_server: "The router address does not answer as VPN Director",
    error_http_prefix: "The router returned an error",
    error_no_router: "No router address is set and no default gateway was found",
    error_router_changed: "The router address has changed; open the menu again",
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
        fn all_fields(s: &Strings) -> Vec<(&'static str, &'static str, bool)> {
            let Strings {
                app_title,
                status_loading,
                status_busy,
                status_active_prefix,
                status_paused_prefix,
                status_failover_word,
                status_tunnel_down_prefix,
                status_tunnel_down_suffix,
                status_router_stopped,
                status_not_allowed_prefix,
                status_ipv4_required,
                status_cert_changed,
                status_offline,
                menu_disable_vpn,
                menu_enable_vpn,
                menu_trust_cert,
                menu_refresh,
                menu_router_addr,
                menu_language,
                menu_lang_auto,
                menu_lang_ru,
                menu_lang_en,
                menu_exit,
                down_suffix,
                dialog_router_title,
                dialog_router_prompt,
                dialog_router_default_prefix,
                dialog_router_auto_none,
                dialog_router_invalid,
                dialog_ok,
                dialog_cancel,
                confirm_down_title,
                confirm_down_prefix,
                confirm_down_suffix,
                confirm_cert_title,
                confirm_cert_intro,
                confirm_cert_old_label,
                confirm_cert_new_label,
                confirm_cert_question,
                error_title,
                error_rate_limited,
                error_unexpected_server,
                error_http_prefix,
                error_no_router,
                error_router_changed,
            } = *s;
            vec![
                ("app_title", app_title, false),
                ("status_loading", status_loading, true),
                ("status_busy", status_busy, true),
                ("status_active_prefix", status_active_prefix, true),
                ("status_paused_prefix", status_paused_prefix, true),
                ("status_failover_word", status_failover_word, false),
                ("status_tunnel_down_prefix", status_tunnel_down_prefix, true),
                ("status_tunnel_down_suffix", status_tunnel_down_suffix, true),
                ("status_router_stopped", status_router_stopped, true),
                ("status_not_allowed_prefix", status_not_allowed_prefix, true),
                ("status_ipv4_required", status_ipv4_required, true),
                ("status_cert_changed", status_cert_changed, true),
                ("status_offline", status_offline, true),
                ("menu_disable_vpn", menu_disable_vpn, true),
                ("menu_enable_vpn", menu_enable_vpn, true),
                ("menu_trust_cert", menu_trust_cert, true),
                ("menu_refresh", menu_refresh, true),
                ("menu_router_addr", menu_router_addr, true),
                ("menu_language", menu_language, true),
                ("menu_lang_auto", menu_lang_auto, true),
                ("menu_lang_ru", menu_lang_ru, false),
                ("menu_lang_en", menu_lang_en, false),
                ("menu_exit", menu_exit, true),
                ("down_suffix", down_suffix, false),
                ("dialog_router_title", dialog_router_title, true),
                ("dialog_router_prompt", dialog_router_prompt, true),
                (
                    "dialog_router_default_prefix",
                    dialog_router_default_prefix,
                    true,
                ),
                ("dialog_router_auto_none", dialog_router_auto_none, true),
                ("dialog_router_invalid", dialog_router_invalid, true),
                ("dialog_ok", dialog_ok, false),
                ("dialog_cancel", dialog_cancel, true),
                ("confirm_down_title", confirm_down_title, true),
                ("confirm_down_prefix", confirm_down_prefix, true),
                ("confirm_down_suffix", confirm_down_suffix, true),
                ("confirm_cert_title", confirm_cert_title, true),
                ("confirm_cert_intro", confirm_cert_intro, true),
                ("confirm_cert_old_label", confirm_cert_old_label, true),
                ("confirm_cert_new_label", confirm_cert_new_label, true),
                ("confirm_cert_question", confirm_cert_question, true),
                ("error_title", error_title, true),
                ("error_rate_limited", error_rate_limited, true),
                ("error_unexpected_server", error_unexpected_server, true),
                ("error_http_prefix", error_http_prefix, true),
                ("error_no_router", error_no_router, true),
                ("error_router_changed", error_router_changed, true),
            ]
        }

        let ru_fields = all_fields(strings(Lang::Ru));
        let en_fields = all_fields(strings(Lang::En));
        assert_eq!(ru_fields.len(), en_fields.len());
        for ((name, r, must_differ), (en_name, e, _)) in ru_fields.into_iter().zip(en_fields) {
            assert_eq!(name, en_name);
            assert!(!r.is_empty(), "ru.{name} empty");
            assert!(!e.is_empty(), "en.{name} empty");
            if must_differ {
                assert_ne!(r, e, "{name} should differ between RU and EN");
            }
        }
    }
}
