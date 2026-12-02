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
        },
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
}
