use crate::api::{ApiError, RouteInfo, SelfStatus};
use crate::i18n::{strings, Lang, Strings};
use crate::tofu::CertMismatch;

const MAX_TOOLTIP_UTF16: usize = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconKind {
    Green,
    Grey,
    Amber,
    Red,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppState {
    Loading,
    Active(SelfStatus),
    Failover(SelfStatus),
    TunnelDown(SelfStatus),
    Paused(SelfStatus),
    RouterStopped(SelfStatus),
    NotAllowed {
        ip: String,
    },
    Ipv4Required,
    CertMismatch {
        host: String,
        mismatch: CertMismatch,
    },
    Offline {
        message: String,
        cause: Option<ApiError>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuRouteItem {
    pub id: String,
    pub label: String,
    pub checked: bool,
    pub connected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuModel {
    pub icon: TrayIconKind,
    pub tooltip: String,
    pub header: String,
    pub header_detail: Option<String>,
    pub toggle_label: Option<String>,
    pub toggle_enabled: bool,
    pub toggle_action_is_pause: bool,
    pub routes: Vec<MenuRouteItem>,
    pub routes_enabled: bool,
    pub show_trust_cert: bool,
    pub busy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteClickDecision {
    NoOp,
    ConfirmDownThenMove(String),
    MoveNow(String),
}

pub fn derive_state(res: Result<SelfStatus, ApiError>, host: &str) -> AppState {
    match res {
        Ok(status) => {
            if status.stopped {
                return AppState::RouterStopped(status);
            }
            if status.paused {
                return AppState::Paused(status);
            }
            let effective_down = status
                .routes
                .iter()
                .find(|r| r.id == status.effective_route)
                .map(|r| !r.connected)
                .unwrap_or(false);
            if effective_down {
                return AppState::TunnelDown(status);
            }
            if status.failover {
                return AppState::Failover(status);
            }
            AppState::Active(status)
        }
        Err(ApiError::NotAllowed { ip, .. }) => AppState::NotAllowed { ip },
        Err(ApiError::Ipv4Required) => AppState::Ipv4Required,
        Err(ApiError::CertMismatch(mismatch)) => AppState::CertMismatch {
            host: host.to_string(),
            mismatch,
        },
        Err(ApiError::RouterStopped) => AppState::RouterStopped(SelfStatus {
            service: "vpn-director".into(),
            ip: String::new(),
            active: false,
            paused: false,
            stopped: true,
            route: String::new(),
            effective_route: String::new(),
            failover: false,
            routes: Vec::new(),
            tunnels_degraded: false,
        }),
        Err(err) => AppState::Offline {
            message: err.to_string(),
            cause: Some(err),
        },
    }
}

pub fn format_api_error(err: &ApiError, lang: Lang) -> String {
    let s = strings(lang);
    match err {
        ApiError::NotAllowed { ip, .. } => {
            if ip.is_empty() {
                s.status_not_allowed_prefix.to_string()
            } else {
                format!("{} ({ip})", s.status_not_allowed_prefix)
            }
        }
        ApiError::RouterStopped => s.status_router_stopped.to_string(),
        ApiError::Ipv4Required => s.status_ipv4_required.to_string(),
        ApiError::CertMismatch(_) => s.status_cert_changed.to_string(),
        ApiError::Transport(_) => s.status_offline.to_string(),
        ApiError::RateLimited => s.error_rate_limited.to_string(),
        ApiError::UnexpectedServer(_) => s.error_unexpected_server.to_string(),
        ApiError::HttpError { status, message } => {
            format!("{} (HTTP {status}): {message}", s.error_http_prefix)
        }
    }
}

fn route_display_name(status: &SelfStatus, route_id: &str) -> String {
    if let Some(r) = status.routes.iter().find(|r| r.id == route_id) {
        if !r.description.trim().is_empty() {
            return format!("{} — {}", r.id, r.description.trim());
        }
    }
    route_id.to_string()
}

fn format_route_item(r: &RouteInfo, current_route: &str, s: &Strings) -> MenuRouteItem {
    let mut label = if r.description.trim().is_empty() {
        r.id.clone()
    } else {
        format!("{} — {}", r.id, r.description.trim())
    };
    if !r.connected {
        label.push(' ');
        label.push_str(s.down_suffix);
    }
    MenuRouteItem {
        id: r.id.clone(),
        label,
        checked: r.id == current_route,
        connected: r.connected,
    }
}

fn truncate_tooltip(text: &str) -> String {
    let mut units = 0usize;
    let mut out = String::new();
    for ch in text.chars() {
        let len = ch.len_utf16();
        if units + len > MAX_TOOLTIP_UTF16 {
            // Reserve 1 UTF-16 code unit for ellipsis.
            while units + 1 > MAX_TOOLTIP_UTF16 {
                if let Some(last) = out.pop() {
                    units -= last.len_utf16();
                } else {
                    break;
                }
            }
            out.push('…');
            return out;
        }
        out.push(ch);
        units += len;
    }
    out
}

pub fn build_menu(state: &AppState, busy: bool, lang: Lang) -> MenuModel {
    let s = strings(lang);

    let (
        icon,
        base_header,
        toggle_label,
        can_toggle,
        toggle_action_is_pause,
        routes,
        can_route,
        show_trust_cert,
    ) = match state {
        AppState::Loading => (
            TrayIconKind::Grey,
            s.status_loading.to_string(),
            None,
            false,
            false,
            Vec::new(),
            false,
            false,
        ),
        AppState::Active(st) => {
            let rname = route_display_name(st, &st.route);
            let header = format!("● {} ({rname})", s.status_active_prefix);
            let routes = st
                .routes
                .iter()
                .map(|r| format_route_item(r, &st.route, s))
                .collect();
            (
                TrayIconKind::Green,
                header,
                Some(s.menu_disable_vpn.to_string()),
                true,
                true,
                routes,
                true,
                false,
            )
        }
        AppState::Failover(st) => {
            let header = format!(
                "▲ {} ({} → {}, {})",
                s.status_active_prefix, st.route, st.effective_route, s.status_failover_word
            );
            let routes = st
                .routes
                .iter()
                .map(|r| format_route_item(r, &st.route, s))
                .collect();
            (
                TrayIconKind::Amber,
                header,
                Some(s.menu_disable_vpn.to_string()),
                true,
                true,
                routes,
                true,
                false,
            )
        }
        AppState::TunnelDown(st) => {
            let header = format!(
                "▲ {} {} {}",
                s.status_tunnel_down_prefix, st.effective_route, s.status_tunnel_down_suffix
            );
            let routes = st
                .routes
                .iter()
                .map(|r| format_route_item(r, &st.route, s))
                .collect();
            (
                TrayIconKind::Amber,
                header,
                Some(s.menu_disable_vpn.to_string()),
                true,
                true,
                routes,
                true,
                false,
            )
        }
        AppState::Paused(st) => {
            let rname = route_display_name(st, &st.route);
            let header = format!("○ {} ({rname})", s.status_paused_prefix);
            let routes = st
                .routes
                .iter()
                .map(|r| format_route_item(r, &st.route, s))
                .collect();
            (
                TrayIconKind::Grey,
                header,
                Some(s.menu_enable_vpn.to_string()),
                true,
                false,
                routes,
                true,
                false,
            )
        }
        AppState::RouterStopped(st) => {
            let routes = st
                .routes
                .iter()
                .map(|r| format_route_item(r, &st.route, s))
                .collect();
            (
                TrayIconKind::Amber,
                format!("▲ {}", s.status_router_stopped),
                Some(if st.paused {
                    s.menu_enable_vpn.to_string()
                } else {
                    s.menu_disable_vpn.to_string()
                }),
                false,
                !st.paused,
                routes,
                false,
                false,
            )
        }
        AppState::NotAllowed { ip } => {
            let header = if ip.is_empty() {
                format!("✕ {}", s.status_not_allowed_prefix)
            } else {
                format!("✕ {} ({ip})", s.status_not_allowed_prefix)
            };
            (
                TrayIconKind::Red,
                header,
                None,
                false,
                false,
                Vec::new(),
                false,
                false,
            )
        }
        AppState::Ipv4Required => (
            TrayIconKind::Red,
            format!("✕ {}", s.status_ipv4_required),
            None,
            false,
            false,
            Vec::new(),
            false,
            false,
        ),
        AppState::CertMismatch { .. } => (
            TrayIconKind::Amber,
            format!("▲ {}", s.status_cert_changed),
            None,
            false,
            false,
            Vec::new(),
            false,
            true,
        ),
        AppState::Offline { .. } => (
            TrayIconKind::Red,
            format!("✕ {}", s.status_offline),
            None,
            false,
            false,
            Vec::new(),
            false,
            false,
        ),
    };

    let header_detail = match state {
        AppState::Offline { cause, .. } => match cause {
            Some(ApiError::Transport(_)) => None,
            Some(err) => Some(format_api_error(err, lang)),
            None => Some(s.error_no_router.to_string()),
        },
        _ => None,
    };

    let header = if busy {
        format!("⏳ {}", s.status_busy)
    } else {
        base_header
    };
    let tooltip = truncate_tooltip(&format!("{}: {}", s.app_title, header));

    MenuModel {
        icon,
        tooltip,
        header,
        header_detail,
        toggle_label,
        toggle_enabled: can_toggle && !busy,
        toggle_action_is_pause,
        routes,
        routes_enabled: can_route && !busy,
        show_trust_cert: show_trust_cert && !busy,
        busy,
    }
}

pub fn escape_menu_mnemonics(s: &str) -> String {
    s.replace('&', "&&")
}

pub fn route_click_decision(state: &AppState, clicked_route: &str) -> RouteClickDecision {
    let status = match state {
        AppState::Active(st)
        | AppState::Failover(st)
        | AppState::TunnelDown(st)
        | AppState::Paused(st) => st,
        _ => return RouteClickDecision::NoOp,
    };

    if clicked_route.is_empty() || clicked_route == status.route {
        return RouteClickDecision::NoOp;
    }

    let is_down = status
        .routes
        .iter()
        .find(|r| r.id == clicked_route)
        .map(|r| !r.connected)
        .unwrap_or(false);
    if is_down {
        RouteClickDecision::ConfirmDownThenMove(clicked_route.to_string())
    } else {
        RouteClickDecision::MoveNow(clicked_route.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::RouteInfo;

    fn sample_routes() -> Vec<RouteInfo> {
        vec![
            RouteInfo {
                id: "xray".into(),
                route_type: "xray".into(),
                connected: true,
                description: "".into(),
            },
            RouteInfo {
                id: "wgc1".into(),
                route_type: "wireguard".into(),
                connected: true,
                description: "Germany".into(),
            },
            RouteInfo {
                id: "ovpnc1".into(),
                route_type: "openvpn".into(),
                connected: false,
                description: "Netherlands".into(),
            },
        ]
    }

    fn base_status() -> SelfStatus {
        SelfStatus {
            service: "vpn-director".into(),
            ip: "192.168.50.10".into(),
            active: true,
            paused: false,
            stopped: false,
            route: "xray".into(),
            effective_route: "xray".into(),
            failover: false,
            routes: sample_routes(),
            tunnels_degraded: false,
        }
    }

    #[test]
    fn derive_state_maps_all_outcomes() {
        // Active normal
        let st = derive_state(Ok(base_status()), "192.168.50.1:8444");
        let menu = build_menu(&st, false, Lang::Ru);
        assert!(matches!(st, AppState::Active(_)));
        assert_eq!(menu.icon, TrayIconKind::Green);
        assert!(menu.toggle_enabled && menu.toggle_action_is_pause);

        // Failover
        let mut fo = base_status();
        fo.failover = true;
        fo.effective_route = "wgc1".into();
        let st_fo = derive_state(Ok(fo), "192.168.50.1:8444");
        let menu_fo = build_menu(&st_fo, false, Lang::Ru);
        assert!(matches!(st_fo, AppState::Failover(_)));
        assert_eq!(menu_fo.icon, TrayIconKind::Amber);
        assert!(menu_fo.header.contains("xray → wgc1"));

        // Active on down tunnel
        let mut down = base_status();
        down.route = "ovpnc1".into();
        down.effective_route = "ovpnc1".into();
        let st_down = derive_state(Ok(down), "192.168.50.1:8444");
        let menu_down = build_menu(&st_down, false, Lang::En);
        assert!(matches!(st_down, AppState::TunnelDown(_)));
        assert_eq!(menu_down.icon, TrayIconKind::Amber);

        // Paused
        let mut paused = base_status();
        paused.active = false;
        paused.paused = true;
        let st_paused = derive_state(Ok(paused), "192.168.50.1:8444");
        let menu_paused = build_menu(&st_paused, false, Lang::Ru);
        assert!(matches!(st_paused, AppState::Paused(_)));
        assert_eq!(menu_paused.icon, TrayIconKind::Grey);
        assert!(menu_paused.toggle_enabled && !menu_paused.toggle_action_is_pause);
        assert_eq!(menu_paused.toggle_label.as_deref(), Some("Включить VPN"));

        // Router stopped
        let mut stopped = base_status();
        stopped.active = false;
        stopped.stopped = true;
        let st_stopped = derive_state(Ok(stopped), "192.168.50.1:8444");
        let menu_stopped = build_menu(&st_stopped, false, Lang::En);
        assert!(matches!(st_stopped, AppState::RouterStopped(_)));
        assert_eq!(menu_stopped.icon, TrayIconKind::Amber);
        assert!(!menu_stopped.toggle_enabled && !menu_stopped.routes_enabled);

        // NotAllowed
        let st_na = derive_state(
            Err(ApiError::NotAllowed {
                ip: "192.168.50.10".into(),
                observed_cert_sha256: None,
            }),
            "192.168.50.1:8444",
        );
        let menu_na = build_menu(&st_na, false, Lang::Ru);
        assert_eq!(menu_na.icon, TrayIconKind::Red);
        assert!(menu_na.header.contains("192.168.50.10"));

        // CertMismatch
        let st_cm = derive_state(
            Err(ApiError::CertMismatch(CertMismatch {
                expected: "aa".repeat(32),
                actual: "bb".repeat(32),
            })),
            "192.168.50.1:8444",
        );
        let menu_cm = build_menu(&st_cm, false, Lang::En);
        assert_eq!(menu_cm.icon, TrayIconKind::Amber);
        assert!(menu_cm.show_trust_cert);

        // Offline
        let st_off = derive_state(
            Err(ApiError::Transport("connection refused".into())),
            "192.168.50.1:8444",
        );
        let menu_off = build_menu(&st_off, false, Lang::En);
        assert_eq!(menu_off.icon, TrayIconKind::Red);
        assert!(!menu_off.toggle_enabled);
    }

    #[test]
    fn build_menu_disables_controls_while_busy() {
        let st = derive_state(Ok(base_status()), "192.168.50.1:8444");
        let menu = build_menu(&st, true, Lang::Ru);
        assert!(menu.busy);
        assert!(!menu.toggle_enabled);
        assert!(!menu.routes_enabled);
        assert!(menu.header.contains("Применение"));
    }

    #[test]
    fn build_menu_formats_route_labels_with_description_and_down() {
        let mut fo = base_status();
        fo.failover = true;
        fo.effective_route = "wgc1".into();
        let st = derive_state(Ok(fo), "192.168.50.1:8444");
        let menu = build_menu(&st, false, Lang::En);
        assert_eq!(menu.routes.len(), 3);
        assert_eq!(menu.routes[0].label, "xray");
        assert!(menu.routes[0].checked);
        assert_eq!(menu.routes[1].label, "wgc1 — Germany");
        assert!(!menu.routes[1].checked);
        assert_eq!(menu.routes[2].label, "ovpnc1 — Netherlands (down)");
        assert!(!menu.routes[2].connected);
    }

    #[test]
    fn route_click_decision_handles_noop_failover_and_down_warning() {
        let mut fo = base_status();
        fo.failover = true;
        fo.effective_route = "wgc1".into();
        let st = derive_state(Ok(fo), "192.168.50.1:8444");

        assert_eq!(route_click_decision(&st, "xray"), RouteClickDecision::NoOp);
        assert_eq!(
            route_click_decision(&st, "wgc1"),
            RouteClickDecision::MoveNow("wgc1".into())
        );
        assert_eq!(
            route_click_decision(&st, "ovpnc1"),
            RouteClickDecision::ConfirmDownThenMove("ovpnc1".into())
        );
    }

    #[test]
    fn escape_menu_mnemonics_doubles_ampersands() {
        assert_eq!(escape_menu_mnemonics("Germany"), "Germany");
        assert_eq!(escape_menu_mnemonics("US & Canada"), "US && Canada");
        assert_eq!(escape_menu_mnemonics("A && B &"), "A &&&& B &&");
    }

    #[test]
    fn format_api_error_localizes_all_variants_in_both_languages() {
        let cert_mismatch = CertMismatch {
            expected: "aa".repeat(32),
            actual: "bb".repeat(32),
        };
        let cases: Vec<(ApiError, String, String)> = vec![
            (
                ApiError::NotAllowed {
                    ip: "192.168.50.10".into(),
                    observed_cert_sha256: None,
                },
                "Управление не разрешено (192.168.50.10)".into(),
                "Not allowed on router (192.168.50.10)".into(),
            ),
            (
                ApiError::RouterStopped,
                strings(Lang::Ru).status_router_stopped.into(),
                strings(Lang::En).status_router_stopped.into(),
            ),
            (
                ApiError::Ipv4Required,
                strings(Lang::Ru).status_ipv4_required.into(),
                strings(Lang::En).status_ipv4_required.into(),
            ),
            (
                ApiError::CertMismatch(cert_mismatch),
                strings(Lang::Ru).status_cert_changed.into(),
                strings(Lang::En).status_cert_changed.into(),
            ),
            (
                ApiError::Transport("connection refused".into()),
                strings(Lang::Ru).status_offline.into(),
                strings(Lang::En).status_offline.into(),
            ),
            (
                ApiError::RateLimited,
                "Слишком много запросов, повторите чуть позже".into(),
                "Too many requests, try again shortly".into(),
            ),
            (
                ApiError::UnexpectedServer("not vpn-director".into()),
                "По этому адресу отвечает не VPN Director".into(),
                "The router address does not answer as VPN Director".into(),
            ),
            (
                ApiError::HttpError {
                    status: 500,
                    message: "apply failed".into(),
                },
                "Роутер вернул ошибку (HTTP 500): apply failed".into(),
                "The router returned an error (HTTP 500): apply failed".into(),
            ),
        ];

        for (err, want_ru, want_en) in cases {
            assert_eq!(format_api_error(&err, Lang::Ru), want_ru);
            assert_eq!(format_api_error(&err, Lang::En), want_en);
        }
    }

    #[test]
    fn build_menu_header_detail_covers_offline_causes_and_other_states() {
        // Offline with HttpError has localized header_detail in both languages (and stays when busy).
        let st_http = derive_state(
            Err(ApiError::HttpError {
                status: 500,
                message: "failed to load configuration".into(),
            }),
            "192.168.50.1:8444",
        );
        let menu_ru = build_menu(&st_http, false, Lang::Ru);
        assert_eq!(
            menu_ru.header_detail.as_deref(),
            Some("Роутер вернул ошибку (HTTP 500): failed to load configuration")
        );
        let menu_en = build_menu(&st_http, false, Lang::En);
        assert_eq!(
            menu_en.header_detail.as_deref(),
            Some("The router returned an error (HTTP 500): failed to load configuration")
        );
        let menu_busy = build_menu(&st_http, true, Lang::En);
        assert_eq!(menu_busy.header_detail, menu_en.header_detail);

        // Offline with Transport has no header_detail.
        let st_transport = derive_state(
            Err(ApiError::Transport("timed out".into())),
            "192.168.50.1:8444",
        );
        assert_eq!(
            build_menu(&st_transport, false, Lang::En).header_detail,
            None
        );
        assert_eq!(
            build_menu(&st_transport, false, Lang::Ru).header_detail,
            None
        );

        // Offline without a cause (no router / gateway) uses error_no_router.
        let st_no_router = AppState::Offline {
            message: "No router address or default gateway found".into(),
            cause: None,
        };
        assert_eq!(
            build_menu(&st_no_router, false, Lang::Ru)
                .header_detail
                .as_deref(),
            Some(strings(Lang::Ru).error_no_router)
        );
        assert_eq!(
            build_menu(&st_no_router, false, Lang::En)
                .header_detail
                .as_deref(),
            Some(strings(Lang::En).error_no_router)
        );

        // Other states have no header_detail.
        assert_eq!(
            build_menu(&AppState::Loading, false, Lang::En).header_detail,
            None
        );
        let st_active = derive_state(Ok(base_status()), "192.168.50.1:8444");
        assert_eq!(build_menu(&st_active, false, Lang::En).header_detail, None);
    }
}
